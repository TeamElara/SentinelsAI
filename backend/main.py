"""Sentinels API — the FastAPI application object.

This module owns `app`. Uvicorn imports it by the string "main:app" and drives
it; nothing here opens a socket or listens on a port itself.

Run locally:
    .venv/Scripts/python.exe -m uvicorn main:app --reload
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import re
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Optional
from urllib.parse import urlparse

import secrets

import anyio
import httpx
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse, Response, StreamingResponse
from pydantic import BaseModel, Field, field_validator

# Loads backend/.env into the process's environment (GROQ_API_KEY, if
# present) once, at startup — so ai/analyst.py's os.environ.get() call later,
# at request time, sees it without every module that wants an env var
# needing to load .env itself.
#
# Explicit path, not bare load_dotenv(): with no argument, python-dotenv
# searches the *current working directory* and upward for a .env — and the
# working directory uvicorn is launched from (e.g. the repo root, per
# .claude/launch.json) is not necessarily this file's own directory. Search
# never goes *into* a subdirectory, so a bare call silently finds nothing and
# every env-gated feature (sign-in, autofix) fails with "not configured"
# despite backend/.env being filled in correctly.
load_dotenv(Path(__file__).parent / ".env")

from agents.registry import list_agents  # noqa: E402
from agents.repo_registry import list_repo_agents  # noqa: E402
from ai.chat import answer as chat_answer  # noqa: E402
from ai.client import get_api_key  # noqa: E402
from ai.fixes import get_or_generate_fix  # noqa: E402
from ai.prompts import PROMPT_VERSION  # noqa: E402
from auth.deps import current_user, optional_user  # noqa: E402
from auth.gate import sign_in_refusal  # noqa: E402
from auth.switches import require_scans_running, require_writes_running  # noqa: E402
from auth.github_oauth import (  # noqa: E402
    authorize_url,
    exchange_code,
    fetch_identity,
    get_app_slug,
    get_callback_url,
    get_frontend_origin,
    get_webhook_secret,
    install_url,
    last_exchange_error,
    list_user_installation_ids,
    missing_settings,
    oauth_configured,
)
from auth.session import (  # noqa: E402
    COOKIE_NAME,
    SESSION_TTL,
    cookie_value,
    get_session_secret,
    hash_token,
    new_token,
    session_expiry,
    token_from_cookie,
)
from db import init_db  # noqa: E402
import domains  # noqa: E402
from models import AgentInfo, AgentResult, AuditLogEntry, ChatMessage, ChecklistItem, DomainCheckResult, DomainClaim, DomainList, FixApplication, FixApplicationState, FixApplyPreview, FixPlan, FixSuggestion, FixSummary, GitHubInstallation, RepoFileEntry, ScanReport, ScanRepoLink, ScanRequest, ScanSummary, User, VerificationResult  # noqa: E402
from observability import init_error_tracking  # noqa: E402
from orchestrator import run_scan, run_scan_stream  # noqa: E402
from usage import has_reservation  # noqa: E402
from budgeted_operations import charged, scan_operation, pdf_operation, stream_response, get_usage  # noqa: E402
from github_api import GitHubUnavailable  # noqa: E402
from remediation.apply import ApplyError, apply_fixes, refresh_applications  # noqa: E402
from remediation.linking import is_valid_name, is_valid_ref  # noqa: E402
from remediation.patch import PlanValidationError  # noqa: E402
from remediation.planning import NotARepoScan, build_bundle_zip, plan_and_save, preview_plan  # noqa: E402
from remediation.registry import fixable_findings  # noqa: E402
from remediation.tokens import fetch_installation  # noqa: E402
from remediation.verify import VerifyError, verify_finding  # noqa: E402
from repo_orchestrator import run_repo_scan, run_repo_scan_stream  # noqa: E402
from report.registry import get_exporter, list_formats  # noqa: E402
from storage.account import delete_account  # noqa: E402
from storage.chat import load_messages  # noqa: E402
from storage import domains as domain_claims  # noqa: E402
from storage.fixes import load_fixes_for_scan  # noqa: E402
from storage.installations import (  # noqa: E402
    InstallationOwnedByAnotherUser,
    list_installations,
    revoke_installation,
    revoke_installation_everywhere,
    save_installation,
)
from storage.scan_links import delete_scan_repo_link, get_scan_repo_link, save_scan_repo_link  # noqa: E402
from storage.remediation import list_audit, list_audit_for_user, list_fix_applications, write_audit  # noqa: E402
from storage.repo_files import get_repo_files  # noqa: E402
from storage.scans import delete_scan, get_scan, list_scans, scan_owner, update_checklist_item  # noqa: E402
from storage.users import delete_session, sign_in  # noqa: E402

# A plain stdlib config, not a vendor logging service: every deploy target
# this project actually uses (Render, `uvicorn` locally) already captures
# stdout/stderr as its log stream, so the only thing missing was a consistent
# format and a level. Anything code below logs via `logging.getLogger(__name__)`
# — a plain per-module logger, not this root logger directly — so a log line
# always carries the module that produced it.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

logger = logging.getLogger(__name__)

# Creates backend/data/sentinels.db and brings its schema up to date if it
# isn't already — safe to call on every startup (see db.init_db's docstring).
init_error_tracking()
init_db()


@asynccontextmanager
async def _lifespan(app):
    try:
        yield
    finally:
        from remote_db import shutdown
        await asyncio.to_thread(shutdown)

VERSION = "0.1.0"

app = FastAPI(
    title="Sentinels",
    description="Passive website security auditor. Read-only checks only.",
    version=VERSION,
    lifespan=_lifespan,
)

# The browser treats http://localhost:3000 (the Next.js frontend) and
# http://localhost:8000 (this API) as different origins — same host, different
# port is enough — and by default refuses to let JavaScript on one read a
# response from the other. This middleware sends the headers that grant that
# permission explicitly.
#
# Listing explicit origins rather than allow_origins=["*"] is deliberate: a
# wildcard would let a page on *any* site drive this API using the visitor's
# machine as the source of the scan traffic. For a tool that makes outbound
# requests to third-party sites, that's a genuinely bad default to ship.
#
# The two localhost origins keep a fresh clone working with no configuration;
# get_frontend_origin() (same env var the post-sign-in redirect already uses)
# adds the deployed frontend's real origin once SENTINELS_FRONTEND_ORIGIN is
# set, so production doesn't need a second place to name that URL.
#
# allow_credentials=True (PLAN-v5 Stage 0) is what lets the browser attach the
# session cookie to a cross-port request at all — without it the cookie is
# silently dropped and every protected route looks like it's rejecting a
# signed-in user. The two are a package deal in the CORS spec: a wildcard
# origin and allow_credentials cannot be combined, which is one more reason
# the explicit origin list above was already the right call.
_DEPLOYED_FRONTEND_ORIGIN = get_frontend_origin()
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(
        {"http://localhost:3000", "http://127.0.0.1:3000", _DEPLOYED_FRONTEND_ORIGIN}
    ),
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type"],
    allow_credentials=True,
)

# Cookie flags shared by both the login and logout responses, so the two can
# never drift apart — a cookie set with one set of flags and cleared with
# another can end up not actually clearing (the browser treats "same name,
# different path/attrs" as a different cookie).
#
# secure follows the deployed frontend's own scheme rather than being a fixed
# True/False: True unconditionally would break local http://localhost dev
# (browsers refuse to send a Secure cookie over plain HTTP), and False
# unconditionally would ship a session cookie that travels over plain HTTP in
# production. SENTINELS_FRONTEND_ORIGIN starting with https:// is already the
# signal for "this is a real deployment," so it doubles as this one too.
_COOKIE_KWARGS = dict(
    key=COOKIE_NAME,
    httponly=True,       # invisible to page JavaScript — an XSS bug can't read it
    samesite="lax",      # sent on top-level navigation, not on cross-site POSTs
    secure=_DEPLOYED_FRONTEND_ORIGIN.startswith("https://"),
    path="/",
)


def load_owned_scan(scan_id: str, user: User) -> ScanReport:
    """The one way a route reads a stored scan: only its owner gets it back.

    Signing in proves who someone is; it doesn't make every scan theirs, and a
    scan id being a hard-to-guess UUID is not authorization either. Someone
    else's scan, an unowned (pre-Stage-0) scan and a scan that doesn't exist
    all raise the same 404 — a 403 would confirm to a stranger that the id is
    real.
    """
    if scan_owner(scan_id) != user.id:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id!r} not found")
    report = get_scan(scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id!r} not found")
    return report


# The values of the browser's `Sec-Fetch-Site` header that may start a scan.
# "same-site" stays allowed because local development runs the frontend on
# localhost:3000 against the API on localhost:8000, which the browser calls
# same-site, not same-origin. Production goes through the frontend's own
# /api rewrite, so it arrives as same-origin.
_SCAN_START_SITES = {"same-origin", "same-site"}


def reject_cross_site_scan_start(request: Request) -> None:
    """Refuse a scan started from another website.

    The stream routes start a scan from a plain GET, and a `SameSite=lax`
    session cookie still rides along on a top-level GET navigation from any
    site. Without this check, a page elsewhere could send a signed-in user
    to `/scan/stream?url=…` and run a scan on their account and quota.

    Current browsers always send `Sec-Fetch-Site`. A request without it (curl,
    the test client) is let through to the normal sign-in check, which means
    a browser too old to send the header isn't protected by this check.
    """
    site = request.headers.get("sec-fetch-site")
    if site is not None and site not in _SCAN_START_SITES:
        raise HTTPException(
            status_code=403,
            detail="Scans can only be started from Sentinels itself.",
        )


@app.get("/")
def root() -> dict:
    """Signpost for anyone who opens the bare host, so it isn't a blank 404."""
    return {"service": "Sentinels", "docs": "/docs", "health": "/health"}


@app.get("/health")
def health() -> dict:
    """Liveness check.

    Deliberately does no work — no network calls, no disk, no agents. Its only
    job is to answer "is this process up and routing?". If it ever gets slow,
    a monitor watching it can no longer tell "server down" from "server busy".
    """
    return {
        "status": "ok",
        "service": "Sentinels",
        "version": VERSION,
        "time": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/auth/github/login")
def auth_login(request: Request) -> RedirectResponse:
    """Send the browser to GitHub to sign in.

    The `state` value is round-tripped through the cookie itself rather than
    server-side session storage — there's no session yet to store it in, this
    is how one gets created. It's a plain httponly cookie, short-lived enough
    (10 minutes) that it only ever needs to survive the trip to github.com and
    back.
    """
    if not oauth_configured():
        raise HTTPException(
            status_code=503,
            detail=f"GitHub sign-in is not configured. Missing: {', '.join(missing_settings())}.",
        )
    state = secrets.token_urlsafe(24)
    redirect_uri = get_callback_url(str(request.url_for("auth_callback")))
    response = RedirectResponse(authorize_url(state, redirect_uri))
    response.set_cookie(
        "sentinels_oauth_state", state, httponly=True, samesite="lax", max_age=600, path="/",
    )
    return response


@app.get("/auth/github/callback")
async def auth_callback(
    request: Request,
    code: str = "",
    state: str = "",
    installation_id: int = 0,
    setup_action: str = "",
) -> RedirectResponse:
    """GitHub's landing point after the user approves (or denies) sign-in, and
    after they install the App.

    With "Request user authorization (OAuth) during installation" on, GitHub
    turns the App's Setup URL off and sends the browser to the *callback* URL
    after an install, with `installation_id` and `setup_action` added. An
    install redirect is told apart by `installation_id`, which a sign-in
    redirect never carries, and goes to the install logic instead of being
    read as a sign-in whose state cookie doesn't match.

    For a sign-in:

    Trades `code` for a token, reads the identity it belongs to, opens a
    session, and sends the browser back to the app with the session cookie
    set. Every failure path redirects to the frontend's login page with a
    `?error=` instead of showing a bare API error page — the user is on a
    browser tab, not a curl session.
    """
    if installation_id:
        return await auth_install_callback(
            request,
            installation_id=installation_id,
            setup_action=setup_action,
            state=state,
            code=code,
        )

    frontend = get_frontend_origin()
    expected_state = request.cookies.get("sentinels_oauth_state")

    def _fail(reason: str) -> RedirectResponse:
        return RedirectResponse(f"{frontend}/login?error={reason}")

    if not expected_state or state != expected_state:
        return _fail("state_mismatch")
    if not code:
        return _fail("missing_code")

    secret = get_session_secret()
    if secret is None:
        return _fail("server_not_configured")

    redirect_uri = get_callback_url(str(request.url_for("auth_callback")))
    token = await exchange_code(code, redirect_uri)
    if token is None:
        return _fail("exchange_failed")

    identity = await fetch_identity(token)
    if identity is None:
        return _fail("identity_failed")

    refusal = sign_in_refusal(identity.github_id)
    if refusal is not None:
        return _fail(refusal)

    session_token = new_token()
    await asyncio.to_thread(sign_in,
        github_id=identity.github_id,
        github_login=identity.login,
        avatar_url=identity.avatar_url,
        token_hash=hash_token(session_token),
        expires_at=session_expiry(),
    )

    response = RedirectResponse(frontend)
    response.delete_cookie("sentinels_oauth_state", path="/")
    response.set_cookie(
        value=cookie_value(session_token, secret),
        max_age=int(SESSION_TTL.total_seconds()),
        **_COOKIE_KWARGS,
    )
    return response


@app.get("/auth/me", response_model=User)
def auth_me(user: User = Depends(current_user)) -> User:
    """Who the current session cookie belongs to."""
    return user


@app.post("/auth/logout")
def auth_logout(request: Request) -> Response:
    """Revoke the current session and clear its cookie.

    Deletes the session row (not just the cookie) so the exact bytes sitting
    in a browser's cookie jar stop working immediately, rather than merely
    being politely asked not to send them again.
    """
    secret = get_session_secret()
    raw = request.cookies.get(COOKIE_NAME)
    if raw and secret:
        token = token_from_cookie(raw, secret)
        if token:
            delete_session(hash_token(token))

    response = Response(status_code=204)
    response.delete_cookie(**_COOKIE_KWARGS)
    return response


@app.get("/auth/github/install")
def auth_install(user: User = Depends(current_user)) -> RedirectResponse:
    """Send a signed-in user to GitHub to install the App on their account.

    Requires a session, unlike `/auth/github/login`: the callback has to know
    which Sentinels user the resulting installation belongs to, and there is
    nobody to attribute it to if the browser arrives here anonymous.
    """
    if get_app_slug() is None:
        raise HTTPException(
            status_code=503,
            detail="Repository access is not configured. Missing: GITHUB_APP_SLUG.",
        )
    state = secrets.token_urlsafe(24)
    response = RedirectResponse(install_url(state))
    response.set_cookie(
        "sentinels_install_state", state, httponly=True, samesite="lax", max_age=600, path="/",
    )
    return response


@app.get("/auth/github/install/callback")
async def auth_install_callback(
    request: Request,
    installation_id: int = 0,
    setup_action: str = "",
    state: str = "",
    code: str = "",
) -> RedirectResponse:
    """GitHub's landing point after the user installs (or configures) the App.

    The redirect carries an `installation_id` and nothing that proves the
    person arriving owns it: `state` only ties the redirect to this browser's
    own session, and anyone can type another account's installation id into
    the URL. So the callback asks GitHub, as the person:

      1. the `code` GitHub adds (the App's "request user authorization during
         installation" setting) is traded for a token for whoever completed
         the flow;
      2. that token's GitHub id must be the signed-in Sentinels user's;
      3. the installation id must be one that user can access.

    Only then does it ask GitHub, as the App, *which account* the installation
    covers — `account_login` is what every later write check compares against.
    Being able to access an installation still isn't permission to write to
    its repositories; `remediation/access.py` checks that per repository.
    """
    frontend = get_frontend_origin()
    expected_state = request.cookies.get("sentinels_install_state")

    def _fail(reason: str, detail: str | None = None) -> RedirectResponse:
        # `detail` is a short fixed code (GitHub's own `error` value, see
        # github_oauth.last_exchange_error), shown on the settings page so a
        # refusal says why. Anything that isn't a plain lowercase code is dropped.
        suffix = f"&reason={detail}" if detail and re.fullmatch(r"[a-z][a-z0-9_]{0,39}", detail) else ""
        response = RedirectResponse(f"{frontend}/settings?install_error={reason}{suffix}")
        response.delete_cookie("sentinels_install_state", path="/")
        return response

    if not expected_state or not state or state != expected_state:
        return _fail("state_mismatch")
    if not installation_id:
        return _fail("missing_installation")

    user = await asyncio.to_thread(optional_user, request)
    if user is None:
        return _fail("not_signed_in")

    if not code:
        return _fail("authorization_required")
    access_token = await exchange_code(code)
    if access_token is None:
        return _fail("authorization_failed", last_exchange_error())
    identity = await fetch_identity(access_token)
    if identity is None or identity.github_id != user.github_id:
        return _fail("identity_mismatch")
    accessible = await list_user_installation_ids(access_token)
    if accessible is None:
        return _fail("installation_lookup_failed")
    if installation_id not in accessible:
        return _fail("installation_not_yours")

    async with httpx.AsyncClient(timeout=10.0) as client:
        metadata = await fetch_installation(client, installation_id)
    if metadata is None:
        return _fail("installation_lookup_failed")

    account = (metadata.get("account") or {}).get("login")
    if not isinstance(account, str) or not account:
        return _fail("installation_lookup_failed")

    try:
        await asyncio.to_thread(save_installation,
            user_id=user.id,
            installation_id=installation_id,
            account_login=account,
            repo_selection=metadata.get("repository_selection") or "selected",
            permissions=metadata.get("permissions") or {},
        )
    except InstallationOwnedByAnotherUser:
        return _fail("installation_taken")

    response = RedirectResponse(f"{frontend}/settings?installed={account}")
    response.delete_cookie("sentinels_install_state", path="/")
    return response


# What GitHub's `installation` event says about an installation going away.
# `unsuspend` is deliberately absent: a suspended installation was revoked here
# and coming back means connecting it again, which re-runs the proof in the
# install callback instead of trusting a webhook to restore write access.
_INSTALLATION_ENDED = {"deleted", "suspend"}


@app.post("/github/webhook")
async def github_webhook(request: Request) -> dict:
    """GitHub tells Sentinels when someone removes or suspends the App.

    Without this, an uninstalled App still shows as connected here. The route
    has no session — GitHub is the caller — so the request is authenticated by
    the HMAC signature GitHub puts in `X-Hub-Signature-256`, computed with the
    shared webhook secret over the raw body. The signature is checked before
    the body is parsed, and compared in constant time.
    """
    secret = get_webhook_secret()
    if secret is None:
        raise HTTPException(status_code=503, detail="Webhooks are not configured. Missing: GITHUB_APP_WEBHOOK_SECRET.")

    body = await request.body()
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    supplied = request.headers.get("x-hub-signature-256", "")
    if not hmac.compare_digest(expected.encode(), supplied.encode()):
        raise HTTPException(status_code=401, detail="Invalid signature.")

    event = request.headers.get("x-github-event", "")
    if event == "ping":
        return {"ok": True}
    if event != "installation":
        return {"ok": True, "ignored": event}

    try:
        payload = json.loads(body)
        action = payload["action"]
        installation_id = payload["installation"]["id"]
    except (ValueError, KeyError, TypeError):
        raise HTTPException(status_code=400, detail="Malformed installation event.")
    if not isinstance(installation_id, int) or action not in _INSTALLATION_ENDED:
        return {"ok": True, "ignored": f"installation.{action}"}

    revoked = await asyncio.to_thread(revoke_installation_everywhere, installation_id)
    logger.info("github webhook: installation %s %s, %s grant(s) revoked", installation_id, action, revoked)
    return {"ok": True, "revoked": revoked}


class DeleteAccountRequest(BaseModel):
    confirm_login: str


@app.delete("/account")
def account_delete(body: DeleteAccountRequest, user: User = Depends(current_user)) -> Response:
    """Delete the signed-in account and everything it owns (`storage.account`
    spells out what that covers and what is kept).

    The caller has to send their own GitHub login back, so a stray request
    can't delete anything. The response clears the session cookie; the
    session row is already gone with the user. Uninstalling the App on GitHub
    is something only the user can do, and the page tells them so.
    """
    if body.confirm_login.strip().lower() != user.github_login.lower():
        raise HTTPException(
            status_code=400, detail="Type your GitHub login exactly to confirm deleting the account."
        )
    delete_account(user.id)
    response = Response(status_code=204)
    response.delete_cookie(**_COOKIE_KWARGS)
    return response


@app.get("/installations", response_model=list[GitHubInstallation])
def installations_list(user: User = Depends(current_user)) -> list[GitHubInstallation]:
    """The repository-write grants this user currently holds."""
    return list_installations(user.id)


@app.post("/installations/{installation_id}/revoke")
def installations_revoke(
    installation_id: int, user: User = Depends(current_user)
) -> Response:
    """Stop Sentinels using one installation. 404 if the caller has no live
    grant with that id — including when it belongs to somebody else, which is
    deliberately indistinguishable from "no such installation".

    This is only half a revocation, and the response says so: the App stays
    installed on GitHub until the user removes it there. Sentinels can only
    promise to stop using it, which is what this row now records.
    """
    if not revoke_installation(user.id, installation_id):
        raise HTTPException(status_code=404, detail="No active installation with that id.")
    return Response(status_code=204)


@app.get("/audit", response_model=list[AuditLogEntry])
def audit_list(limit: int = 100, user: User = Depends(current_user)) -> list[AuditLogEntry]:
    """This account's recent remediation history, across every scan (PLAN-v5
    Stage E) -- the rows `write_audit` has been recording since Stage B,
    surfaced for the first time anywhere wider than a direct query.
    """
    return [AuditLogEntry(**row) for row in list_audit_for_user(user.id, limit=limit)]


class LinkRepoRequest(BaseModel):
    installation_id: int
    repo: str
    ref: Optional[str] = None

    @field_validator("repo")
    @classmethod
    def _repo_is_a_name(cls, value: str) -> str:
        if not is_valid_name(value):
            raise ValueError("repo must be a repository name: letters, digits, '.', '-' and '_' only.")
        return value

    @field_validator("ref")
    @classmethod
    def _ref_is_plain(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and not is_valid_ref(value):
            raise ValueError("ref must be a plain branch, tag or commit name.")
        return value


@app.post("/scans/{scan_id}/link-repo", response_model=ScanRepoLink)
def scan_link_repo(
    scan_id: str, body: LinkRepoRequest, user: User = Depends(current_user)
) -> ScanRepoLink:
    """Link a URL scan to the repository that serves its site (PLAN-v5 Stage D)
    -- the bridge a header finding needs, since it has no repository of its
    own to patch.

    `owner` always comes from the installation's own `account_login`, never
    typed by the caller, so a link can never point at an account they hold
    no grant on -- the same shape invariant #4 already enforces for applying
    a fix.
    """
    report = load_owned_scan(scan_id, user)
    if report.target_type != "url":
        raise HTTPException(
            status_code=400, detail="Only a URL scan can be linked to a repository."
        )

    installation = next(
        (i for i in list_installations(user.id) if i.installation_id == body.installation_id),
        None,
    )
    if installation is None:
        raise HTTPException(
            status_code=403, detail="No active installation with that id."
        )

    return save_scan_repo_link(
        scan_id, user.id, installation.installation_id, installation.account_login,
        body.repo, body.ref,
    )


@app.get("/scans/{scan_id}/link-repo", response_model=Optional[ScanRepoLink])
def scan_get_link(scan_id: str, user: User = Depends(current_user)) -> ScanRepoLink | None:
    """The repository currently linked to this scan, or `null`."""
    load_owned_scan(scan_id, user)
    link = get_scan_repo_link(scan_id)
    if link is None or link.user_id != user.id:
        return None
    return link


@app.delete("/scans/{scan_id}/link-repo")
def scan_unlink_repo(scan_id: str, user: User = Depends(current_user)) -> Response:
    """Unlink a scan's repository. 404 if there was nothing to unlink,
    including a link that belongs to somebody else."""
    load_owned_scan(scan_id, user)
    if not delete_scan_repo_link(scan_id, user.id):
        raise HTTPException(status_code=404, detail="No linked repository to remove.")
    return Response(status_code=204)


class UrlScanRequest(ScanRequest):
    """`POST /scan`'s body: the address, plus the person saying they may test it."""

    permission_confirmed: bool = False


def require_permission(confirmed: bool, user: User, url: str, *, record: bool = True) -> None:
    """A website scan sends requests to someone's site, so the caller has to say
    they own it or may test it, and that statement is recorded.

    This records an assertion, not proof of ownership: it makes the person say
    it, and leaves a row saying they did. Proving ownership (a DNS record or a
    file on the site) is a later step. The row is written before the scan
    starts, so it exists even when the scan is then refused. `record=False`
    checks the statement without logging it again, for a stream reconnecting
    to a scan whose start was already logged.
    """
    if not confirmed:
        raise HTTPException(
            status_code=400,
            detail="Confirm that you own this website or have written permission to security-test it.",
        )
    if record:
        write_audit(user.id, None, None, "scan_permission_confirmed", url)


def require_verified_domain(user: User, url: str) -> None:
    """With `SENTINELS_REQUIRE_DOMAIN_VERIFICATION` on, a website scan needs a
    host the caller has proven they control (`domains.py`). The checkbox above
    is a statement; this is the proof, for when strangers can sign up."""
    if not domains.required():
        return
    try:
        host = domains.host_of(url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not domain_claims.is_verified(user.id, host):
        raise HTTPException(
            status_code=403,
            detail=f"Verify that you control {host} before scanning it: Settings, then Your domains.",
        )


class AddDomainRequest(BaseModel):
    host: str = Field(max_length=300)


def _owned_claim(user: User, host: str) -> DomainClaim:
    """The caller's claim on `host`, or the same 404 whether nobody claimed it
    or someone else did."""
    claim = domain_claims.get_claim(user.id, host.strip().lower().rstrip("."))
    if claim is None:
        raise HTTPException(status_code=404, detail="You haven't added that domain.")
    return claim


@app.get("/domains", response_model=DomainList)
def domains_list(user: User = Depends(current_user)) -> DomainList:
    return DomainList(required=domains.required(), domains=domain_claims.list_claims(user.id))


@app.post("/domains", response_model=DomainClaim)
def domains_add(body: AddDomainRequest, user: User = Depends(current_user)) -> DomainClaim:
    try:
        host = domains.claimable_host(body.host)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        return domain_claims.add_claim(user.id, host)
    except domain_claims.TooManyClaims:
        raise HTTPException(
            status_code=400,
            detail=f"You can add up to {domains.MAX_CLAIMS_PER_USER} domains. Remove one first.",
        ) from None


@app.post(
    "/domains/{host}/check",
    response_model=DomainCheckResult,
    dependencies=[Depends(require_scans_running)],
)
async def domains_check(host: str, user: User = Depends(current_user)) -> DomainCheckResult:
    """Look for the TXT record, then the file. The file check sends one request
    to the person's host, so checks are spaced out and paused with scans."""
    claim = await asyncio.to_thread(_owned_claim, user, host)
    if claim.verified_at is not None:
        return DomainCheckResult(domain=claim)
    try:
        await asyncio.to_thread(domain_claims.start_check, user.id, claim.host)
    except domain_claims.CheckedTooRecently:
        raise HTTPException(
            status_code=429,
            detail=f"Wait {domains.CHECK_COOLDOWN_SECONDS} seconds between checks.",
        ) from None
    method, problems = await domains.prove(claim.host, claim.file_contents)
    if method is None:
        return DomainCheckResult(domain=claim, problems=problems)
    await asyncio.to_thread(domain_claims.mark_verified, user.id, claim.host, method)
    await asyncio.to_thread(write_audit, user.id, None, None, "domain_verified", f"{claim.host} ({method})")
    return DomainCheckResult(domain=await asyncio.to_thread(_owned_claim, user, claim.host))


@app.delete("/domains/{host}")
def domains_delete(host: str, user: User = Depends(current_user)) -> Response:
    claim = _owned_claim(user, host)
    domain_claims.delete_claim(user.id, claim.host)
    return Response(status_code=204)


@app.post("/scan", response_model=ScanReport, dependencies=[Depends(require_scans_running)])
async def scan(request: UrlScanRequest, user: User = Depends(current_user)) -> ScanReport:
    """Run a full scan against `request.url` and return the report.

    `async def` here (unlike `/health`'s plain `def`) because this endpoint
    genuinely awaits something — `run_scan` awaits real HTTP requests inside
    the agents it calls.
    """
    await asyncio.to_thread(require_permission, request.permission_confirmed, user, request.url)
    await asyncio.to_thread(require_verified_domain, user, request.url)
    try:
        return await scan_operation(user.id, 'url_scan', lambda: run_scan(request.url, user_id=user.id))
    except ValueError as exc:
        # normalize_url's complaints (empty string, bad scheme, no host) are
        # the client's fault, not the server's — 400, not a 500 crash.
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/repo/scan", response_model=ScanReport, dependencies=[Depends(require_scans_running)])
async def repo_scan(request: ScanRequest, user: User = Depends(current_user)) -> ScanReport:
    """Run a full scan against a public GitHub repo (`request.url`) and
    return the report. The repo-side sibling of `POST /scan` -- same
    request/response shape, same 400-on-ValueError contract, a different
    orchestrator underneath (`repo_orchestrator.run_repo_scan`).

    The live streaming variant (`GET /repo/stream`, mirroring
    `GET /scan/stream`) and the frontend launcher that calls it are R11's
    job (PLAN-v3, Phase R-D); this endpoint exists now so a repo scan is
    independently reachable and verifiable over real HTTP, the same way
    every other milestone in this codebase has been.
    """
    try:
        return await scan_operation(user.id, 'repo_scan', lambda: run_repo_scan(request.url, user_id=user.id))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@asynccontextmanager
async def _closing(stream):
    """Close an async generator when the response using it ends, however it ends.

    A browser that closes the tab cancels the response task mid-stream, and
    leaves the scan generator suspended at its `yield` until the garbage
    collector gets to it, so the scan's agents and sockets would keep running
    in the meantime. Closing it here makes the generator's own `finally`
    blocks (cancel the agents, close the client, free the scan slot) run at
    once.

    The close is shielded because the response task is being cancelled: an
    unshielded `await` here would be cancelled again before the cleanup in
    the generator could run.
    """
    try:
        yield stream
    finally:
        with anyio.CancelScope(shield=True):
            await stream.aclose()


class SseResponse(StreamingResponse):
    """Close the SSE subscriber when its response ends, including disconnects.

    C7's bounded job owns the orchestrator independently of this subscriber.
    The job closes and awaits the orchestrator on completion or deadline;
    reconnecting subscribes to the same job without a second quota charge.
    """

    async def stream_response(self, send) -> None:
        try:
            await super().stream_response(send)
        finally:
            with anyio.CancelScope(shield=True):
                await self.body_iterator.aclose()


def _sse(event: str, data: str) -> str:
    """Format one Server-Sent Events message. `\\n\\n` is the wire format's
    own message terminator — the browser's EventSource won't deliver a
    message until it sees the blank line after it."""
    return f"event: {event}\ndata: {data}\n\n"


@app.get("/scan/stream", dependencies=[Depends(require_scans_running)])
async def scan_stream(
    url: str,
    request: Request,
    request_id: str,
    permission_confirmed: bool = False,
    user: User = Depends(current_user),
) -> StreamingResponse:
    """Run or reconnect to an authenticated, bounded SSE scan job.

    The fetch-based client supplies one canonical UUID request_id across
    reconnects. Account, operation and target are bound to that reservation.
    Permission and cross-site guards precede quota reservation. Agents arrive
    in completion order, followed by the stored report or a failure message.
    Daily exhaustion is an HTTP 429 before the stream starts; ScanBusy inside
    the job produces a failed event and refunds its reservation.
    """
    reject_cross_site_scan_start(request)
    reconnect = await asyncio.to_thread(has_reservation, user.id, 'url_scan', request_id)
    await asyncio.to_thread(require_permission, permission_confirmed, user, url, record=not reconnect)
    await asyncio.to_thread(require_verified_domain, user, url)

    async def events():
        async with _closing(run_scan_stream(url, user_id=user.id)) as stream:
            async for event_name, payload in stream:
                yield event_name, payload.model_dump_json()
    response = await stream_response(user.id, 'url_scan', url, request_id, events)
    return SseResponse(
        response.body_iterator,
        media_type="text/event-stream",
        headers=dict(response.headers),
    )


@app.get("/repo/stream", dependencies=[Depends(require_scans_running)])
async def repo_scan_stream(
    url: str, request: Request, request_id: str, user: User = Depends(current_user)
) -> StreamingResponse:
    """Same repo scan as `POST /repo/scan`, reported as it happens instead of
    all at once. The repo-side sibling of `GET /scan/stream` -- same SSE
    shape (`event: agent` per finished agent, one `event: done` at the end,
    a bad URL reported in-band as `event: failed` since the 200 is already
    committed by the time it's known), a different generator underneath
    (`repo_orchestrator.run_repo_scan_stream`).
    """
    reject_cross_site_scan_start(request)

    async def events():
        async with _closing(run_repo_scan_stream(url, user_id=user.id)) as stream:
            async for event_name, payload in stream:
                yield event_name, payload.model_dump_json()
    response = await stream_response(user.id, 'repo_scan', url, request_id, events)
    return SseResponse(
        response.body_iterator,
        media_type="text/event-stream",
        headers=dict(response.headers),
    )


@app.get("/agents", response_model=list[AgentInfo])
def agents_list() -> list[AgentInfo]:
    """Return metadata for every registered scanner agent."""
    return list_agents()


@app.get("/repo/agents", response_model=list[AgentInfo])
def repo_agents_list() -> list[AgentInfo]:
    """Return metadata for every registered repo-scanner agent."""
    return list_repo_agents()


@app.get("/scans", response_model=list[ScanSummary])
def scans_list(
    limit: int = 20, offset: int = 0, user: User = Depends(current_user)
) -> list[ScanSummary]:
    """List the caller's own stored scans, newest first. Paginate with
    `limit` and `offset`. Unowned (pre-Stage-0) scans are not listed — no
    account can open them (see `load_owned_scan`).
    """
    limit = min(max(limit, 1), 100)
    return list_scans(limit=limit, offset=offset, user_id=user.id)


@app.get("/scans/{scan_id}", response_model=ScanReport)
def scans_get(scan_id: str, user: User = Depends(current_user)) -> ScanReport:
    """Return the full stored ScanReport for `scan_id`."""
    report = load_owned_scan(scan_id, user)
    return report


@app.get("/scans/{scan_id}/agents/{agent_name}", response_model=AgentResult)
def scans_agent_get(scan_id: str, agent_name: str, user: User = Depends(current_user)) -> AgentResult:
    """Return one agent's result slice from a stored scan.

    Used by the per-agent detail page so it only fetches what it needs instead
    of the full report. Returns 404 if either the scan or the agent is missing.
    """
    report = load_owned_scan(scan_id, user)
    for result in report.agents:
        if result.agent == agent_name:
            return result
    raise HTTPException(
        status_code=404,
        detail=f"Agent {agent_name!r} not found in scan {scan_id!r}",
    )


@app.get("/scans/{scan_id}/files", response_model=list[RepoFileEntry])
def scans_files_get(scan_id: str, user: User = Depends(current_user)) -> list[RepoFileEntry]:
    """Return the file tree (path, size, language, finding count) for a repo
    scan. Empty for a URL scan — `target_type` is what the frontend checks
    before ever calling this, but an empty list is also a perfectly valid
    answer on its own, not an error.
    """
    load_owned_scan(scan_id, user)
    return get_repo_files(scan_id)


@app.delete("/scans/{scan_id}")
def scans_delete(scan_id: str, user: User = Depends(current_user)) -> Response:
    """Delete one of the caller's scans and all its findings. Returns 204 on
    success, and 404 for a scan that doesn't exist or isn't theirs.
    """
    load_owned_scan(scan_id, user)
    if not delete_scan(scan_id):
        raise HTTPException(status_code=404, detail=f"Scan {scan_id!r} not found")
    return Response(status_code=204)


@app.get("/scans/{scan_id}/checklist", response_model=list[ChecklistItem])
def checklist_get(scan_id: str, user: User = Depends(current_user)) -> list[ChecklistItem]:
    """Return the deployment checklist for a stored scan."""
    report = load_owned_scan(scan_id, user)
    return report.checklist


class ChecklistAnswer(BaseModel):
    state: str          # "pass" | "fail"
    explanation: str = ""


@app.post("/scans/{scan_id}/checklist/{item_key}", response_model=ChecklistItem)
def checklist_answer(
    scan_id: str, item_key: str, body: ChecklistAnswer, user: User = Depends(current_user)
) -> ChecklistItem:
    """Update a self-attested checklist item's state.

    Only self_attested items are writable — auto and inferred items are computed
    from findings and cannot be overridden here.
    """
    load_owned_scan(scan_id, user)
    if body.state not in ("pass", "fail"):
        raise HTTPException(status_code=422, detail="state must be 'pass' or 'fail'")

    explanation = body.explanation or (
        "Confirmed as done." if body.state == "pass" else "Marked as not done."
    )
    updated = update_checklist_item(scan_id, item_key, body.state, explanation)
    if not updated:
        raise HTTPException(
            status_code=404,
            detail=f"Self-attested item {item_key!r} not found in scan {scan_id!r}",
        )

    # Return the updated item from the DB
    report = load_owned_scan(scan_id, user)
    for item in report.checklist:
        if item.item_key == item_key:
            return item
    raise HTTPException(status_code=404, detail=f"Item {item_key!r} not found")


@app.post("/scans/{scan_id}/findings/{finding_key}/fix", response_model=FixSuggestion)
async def finding_fix(
    scan_id: str, finding_key: str, regenerate: bool = False, user: User = Depends(current_user)
) -> FixSuggestion:
    """Return an AI-generated fix suggestion for one finding (cached).

    First call is a live LLM request (~3-8 s). Subsequent calls return the
    cached result instantly. `?regenerate=true` forces a fresh LLM call.
    With no GROQ_API_KEY: returns 503 with a clear message, never a 500.
    """
    report = await asyncio.to_thread(load_owned_scan, scan_id, user)

    finding = next((f for f in report.findings if f.id == finding_key), None)
    if finding is None:
        raise HTTPException(
            status_code=404,
            detail=f"Finding {finding_key!r} not found in scan {scan_id!r}",
        )

    suggestion = await get_or_generate_fix(scan_id, finding_key, finding, regenerate=regenerate, user_id=user.id)
    if suggestion is None:
        raise HTTPException(status_code=503, detail="Fix suggestion generation failed. Try again.")
    return suggestion


@app.get("/scans/{scan_id}/fix/summary", response_model=FixSummary)
def scan_fix_summary(scan_id: str, user: User = Depends(current_user)) -> FixSummary:
    """How many of this scan's current findings have a deterministic Fixer --
    what the scan overview page's "N fixes available" badge reads.

    Deliberately cheap: `fixable_findings` only calls each Fixer's
    `handles()`, a pure string check with no network involved, so this never
    re-reads the repository the way previewing an actual plan does. That
    also means it can say "might be fixable" but not "is fixable right
    now" -- a Fixer can still find nothing left to do once it reads the
    repo's current state, which is what `GET .../fix/plan` is for.
    """
    report = load_owned_scan(scan_id, user)

    # The scan itself is immutable (conflict #6), so "still needs a fix" has to
    # subtract what fix_applications says is already handled: merged, or
    # verified with the target actually fixed. A verified fix that did NOT
    # work stays counted -- it is still a problem.
    handled = {
        app.finding_key
        for app in list_fix_applications(scan_id)
        if app.state == FixApplicationState.MERGED
        or (
            app.state == FixApplicationState.VERIFIED
            and (app.verification is None or app.verification.target_fixed)
        )
    }
    candidates = [f for f in fixable_findings(report.findings) if f.id not in handled]
    first = candidates[0] if candidates else None
    return FixSummary(
        fixable_count=len(candidates),
        first_finding_key=first.id if first else None,
        first_agent=first.agent if first else None,
    )


@app.get("/scans/{scan_id}/findings/{finding_key}/fix/plan", response_model=Optional[FixPlan])
async def finding_fix_plan(
    scan_id: str, finding_key: str, user: User = Depends(current_user)
) -> FixPlan | None:
    """Preview a deterministic fix for one finding (PLAN-v5 Stage A) --
    computed live against the repo's current GitHub state, never persisted.

    `null` means there's no deterministic Fixer for this finding (only tier
    1/2 findings ever have one) -- a normal answer, not an error; the
    frontend falls back to the existing AI `FixSuggestionPanel`.
    """
    report = await asyncio.to_thread(load_owned_scan, scan_id, user)
    try:
        return await preview_plan(report, finding_key)
    except NotARepoScan as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PlanValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except GitHubUnavailable as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc


# Each key is a round of GitHub reads on the installation's shared rate limit.
MAX_FINDING_KEYS = 100
FindingKeys = Annotated[list[Annotated[str, Field(max_length=200)]], Field(max_length=MAX_FINDING_KEYS)]


class FixPlanRequest(BaseModel):
    finding_keys: FindingKeys


class FixPlanResult(BaseModel):
    finding_key: str
    plan: Optional[FixPlan] = None
    fixable: bool = False


@app.post("/scans/{scan_id}/fix/plan", response_model=list[FixPlanResult])
async def scan_fix_plan(
    scan_id: str, body: FixPlanRequest, user: User = Depends(current_user)
) -> list[FixPlanResult]:
    """Plan and persist a deterministic fix for each requested finding
    (PLAN-v5 Stage A). Every key gets a result even when it isn't fixable
    (`fixable=False`, `plan=null`) -- one unfixable finding in the batch is
    never a reason to fail the whole request.
    """
    report = await asyncio.to_thread(load_owned_scan, scan_id, user)
    if not body.finding_keys:
        raise HTTPException(status_code=422, detail="finding_keys must not be empty")

    try:
        results = await plan_and_save(report, body.finding_keys)
    except NotARepoScan as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except GitHubUnavailable as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc

    return [
        FixPlanResult(finding_key=key, plan=plan, fixable=plan is not None)
        for key, plan in results.items()
    ]


@app.get("/scans/{scan_id}/fix/bundle.zip")
def scan_fix_bundle(scan_id: str, user: User = Depends(current_user)) -> Response:
    """Download every planned fix for a scan as one zip of unified diffs --
    for applying fixes by hand instead of going through Stage B's PR flow
    (not implemented yet). 404 if nothing has been planned via
    `POST /scans/{id}/fix/plan` yet.
    """
    load_owned_scan(scan_id, user)

    bundle = build_bundle_zip(scan_id)
    if bundle is None:
        raise HTTPException(status_code=404, detail="No fix plans have been generated for this scan yet.")

    return Response(
        content=bundle,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="sentinels-fixes-{scan_id[:8]}.zip"'},
    )


class FixApplyRequest(BaseModel):
    finding_keys: FindingKeys
    # Defaults to a dry run on purpose. A request that forgets the flag
    # previews; it never pushes. The dangerous option has to be typed.
    dry_run: bool = True


# `response_model=None` because this endpoint returns one of two shapes and
# they overlap: every field `FixApplyResult` requires also exists on
# `FixApplyPreview`, so a declared union would let pydantic validate a preview
# *as* a result and silently drop the diff. Returning the model unchanged is
# both simpler and the only version that cannot lose data.
@app.post("/scans/{scan_id}/fix/apply", response_model=None)
async def scan_fix_apply(
    scan_id: str, body: FixApplyRequest, user: User = Depends(current_user)
) -> FixApplyPreview | FixApplyResult:
    """Open one pull request containing the saved fix plans for the requested
    findings (PLAN-v5 Stage B).

    With `dry_run` (the default), every check runs and nothing is written —
    the response is exactly what *would* be pushed. With `dry_run: false`,
    the same checks run and then one branch, one commit, and one pull request
    are created. Sentinels never merges it.
    """
    report = await asyncio.to_thread(load_owned_scan, scan_id, user)
    if not body.dry_run:
        require_writes_running()

    try:
        return await apply_fixes(report, user, body.finding_keys, dry_run=body.dry_run)
    except ApplyError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc


@app.get("/scans/{scan_id}/fix/applications", response_model=list[FixApplication])
async def scan_fix_applications(
    scan_id: str, user: User = Depends(current_user)
) -> list[FixApplication]:
    """The remediation history for one scan, with any still-open pull request
    re-read from GitHub first.

    Stage C decides whether to re-verify based on whether a PR merged, so
    `state` has to reflect GitHub's answer rather than what Sentinels last
    happened to see.
    """
    report = await asyncio.to_thread(load_owned_scan, scan_id, user)
    return await refresh_applications(report, user)


@app.post(
    "/scans/{scan_id}/findings/{finding_key}/verify",
    response_model=VerificationResult,
    dependencies=[Depends(require_scans_running)],
)
async def finding_verify(
    scan_id: str, finding_key: str, user: User = Depends(current_user)
) -> VerificationResult:
    """Re-run the agent responsible for one finding and report what changed
    (PLAN-v5 Stage C).

    Downloads the repository again, runs exactly that one agent, and returns
    the real before/after score from the untouched deterministic scorer. When
    a fix Sentinels opened has merged, the matching `fix_applications` row
    moves to `verified` and keeps this result as its evidence; a pull request
    that hasn't merged yet is refused rather than verified against the old
    state of the repository.
    """
    report = await asyncio.to_thread(load_owned_scan, scan_id, user)

    async def verify():
        try:
            return await verify_finding(report, user, finding_key)
        except VerifyError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
    return await charged(user.id, 'verify', verify)


@app.get("/scans/{scan_id}/audit", response_model=list[AuditLogEntry])
def scan_audit(scan_id: str, user: User = Depends(current_user)) -> list[AuditLogEntry]:
    """The audit trail for one scan (PLAN-v5 Stage E), oldest first -- a thin,
    ownership-checked wrapper over the same `list_audit` Stage B has written
    to since the first pull request, never read back until now.
    """
    load_owned_scan(scan_id, user)
    return [AuditLogEntry(**row) for row in list_audit(scan_id)]


class ChatQuestion(BaseModel):
    question: str


@app.post("/scans/{scan_id}/chat", response_model=ChatMessage)
async def chat_post(scan_id: str, body: ChatQuestion, user: User = Depends(current_user)) -> ChatMessage:
    """Ask one question about a completed scan.

    Persists both the user question and the assistant answer to the DB so the
    conversation survives refresh. With no GROQ_API_KEY: returns 503, not 500.
    """
    report = await asyncio.to_thread(load_owned_scan, scan_id, user)
    if not get_api_key():
        raise HTTPException(status_code=503, detail="Chat requires GROQ_API_KEY.")

    question = body.question.strip()
    if not question or len(question) > 12000:
        raise HTTPException(status_code=422, detail="Question must contain 1–12000 characters.")

    msg = await chat_answer(scan_id, report, report.checklist, question, user_id=user.id)
    if msg is None:
        raise HTTPException(status_code=503, detail="Chat answer generation failed. Try again.")
    return msg


@app.get("/scans/{scan_id}/chat", response_model=list[ChatMessage])
def chat_history(scan_id: str, user: User = Depends(current_user)) -> list[ChatMessage]:
    """Return the full conversation history for a scan, oldest first."""
    load_owned_scan(scan_id, user)
    return load_messages(scan_id)


@app.get("/export/formats")
def export_formats() -> list[dict[str, str]]:
    """List every registered export format — id, MIME type, file extension."""
    return list_formats()


@app.get("/scans/{scan_id}/export/{format_id}")
async def scan_export(scan_id: str, format_id: str, user: User = Depends(current_user)) -> Response:
    """Export a stored scan in the given format (pdf | json | markdown).

    Looks up any cached AI fix suggestions for the scan and passes them to
    the exporter — a scan with none still exports cleanly (M19's graceful
    degradation, same rule as the rest of the AI layer).
    """
    exporter = get_exporter(format_id)
    if exporter is None:
        raise HTTPException(status_code=404, detail=f"Unknown export format {format_id!r}")

    report = await asyncio.to_thread(load_owned_scan, scan_id, user)

    fixes = await asyncio.to_thread(load_fixes_for_scan, scan_id, PROMPT_VERSION)
    content = await pdf_operation(user.id, lambda: exporter.render(report, fixes)) if format_id == 'pdf' else await exporter.render(report, fixes)

    host = urlparse(report.url).netloc or "report"
    slug = re.sub(r"[^a-z0-9]+", "-", host.lower()).strip("-") or "report"

    return Response(
        content=content,
        media_type=exporter.media_type,
        headers={
            "Content-Disposition": f'attachment; filename="sentinels-{slug}.{exporter.extension}"'
        },
    )


# `/usage` is registered directly rather than through `budgeted_operations`'s
# router so it is plainly part of `app.routes`, which A2's route inventory test
# walks.
app.add_api_route('/usage', get_usage, methods=['GET'])
