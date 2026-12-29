"""Bugs found by the December 2026 audit, each pinned by the case that showed it.

Grouped by what goes wrong for a user: a pull request that doesn't do what it
says, a "fixed" that wasn't checked, a secret echoed back, a hostile repository
stalling the server, and scan results that are simply wrong.
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import tarfile
import time

import httpx
import pytest

import repo.fetch as fetch
from agents.base import ScanContext
from agents.headers import HeadersAgent
from agents.repo.base import RepoContext, list_repo_files
from agents.repo.config import ConfigAgent
from agents.repo.dependencies import DependenciesAgent
from agents.repo.hygiene import HygieneAgent
from agents.repo.patterns import PatternsAgent
from models import FilePatch, Finding, FixPlan, Severity, Status
from remediation import apply as apply_module
from remediation.apply import ApplyError, apply_fixes
from remediation.dockerfile import DockerRootUserFixer
from remediation.headers_fix import SecurityHeaderFixer
from remediation.scaffolding import CiScaffoldFixer
from remediation.source import FileSource
from tests.test_remediation_apply import BASE, _FakeProvider, _happy_routes, _patch_transport, _seed


def _source(files: dict[str, str], ref: str = "main") -> FileSource:
    def handler(request):
        path = request.url.path.removeprefix("/repos/octo/demo/contents/")
        if path not in files:
            return httpx.Response(404, json={})
        return httpx.Response(200, json={
            "sha": "s", "encoding": "base64",
            "content": base64.b64encode(files[path].encode()).decode(),
        })

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return FileSource(client=client, owner="octo", repo="demo", ref=ref)


def _repo(tmp_path, files: dict[str, str], client=None) -> RepoContext:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return RepoContext(
        repo_url="https://github.com/octo/demo", owner="octo", repo="demo", ref="main",
        root=tmp_path, files=list_repo_files(tmp_path), client=client,
    )


def _finding(id_: str, **kwargs) -> Finding:
    return Finding(id=id_, title="t", category="c", severity=Severity.HIGH, status=Status.FAIL, **kwargs)


# --- Pull requests that must do what they say --------------------------------


def _env_removal():
    finding = _finding("secret-env-committed-.env", file_path=".env", agent="repo-secrets")
    plan = FixPlan(
        finding_key=finding.id, fixer_slug="secret-env-committed", tier=2, summary="Remove .env",
        patches=[FilePatch(path=".env", action="delete", original_sha="envsha", original_content="A=1\n")],
        created_at="2026-12-29T00:00:00+00:00",
    )
    return finding, plan


async def test_removing_a_committed_env_deletes_it_instead_of_emptying_it(temp_db, monkeypatch):
    finding, plan = _env_removal()
    routes = _happy_routes()
    routes[("GET", f"{BASE}/contents/.env")] = (200, {"sha": "envsha", "encoding": "base64", "content": "QT0xCg=="})
    trees, real = [], httpx.AsyncClient

    def handler(request):
        if request.method == "POST" and request.url.path == f"{BASE}/git/trees":
            trees.append(json.loads(request.content))
        status, body = routes.get((request.method, request.url.path), (404, {}))
        return httpx.Response(status, json=body)

    monkeypatch.setattr(
        apply_module.httpx, "AsyncClient",
        lambda **kw: real(transport=httpx.MockTransport(handler), **kw),
    )
    user, report = _seed(temp_db, findings=[finding], plans=[plan])
    await apply_fixes(report, user, [finding.id], dry_run=False, provider=_FakeProvider())

    # A null sha is how the Git Data API spells "this path is gone".
    assert trees[0]["tree"] == [{"path": ".env", "mode": "100644", "type": "blob", "sha": None}]


async def test_an_apply_reads_with_the_installation_token_not_the_public_one(temp_db, monkeypatch):
    """The public token can't see a private repository: its 404 would read as
    "the file was deleted" and abort every fix there."""
    monkeypatch.setenv("SENTINELS_GITHUB_API_TOKEN", "public-token")
    routes, seen, real = _happy_routes(), [], httpx.AsyncClient

    def handler(request):
        seen.append(request.headers.get("authorization"))
        status, body = routes.get((request.method, request.url.path), (404, {}))
        return httpx.Response(status, json=body)

    monkeypatch.setattr(
        apply_module.httpx, "AsyncClient",
        lambda **kw: real(transport=httpx.MockTransport(handler), **kw),
    )
    user, report = _seed(temp_db)
    await apply_fixes(report, user, ["gitignore-present"], dry_run=False, provider=_FakeProvider())
    assert set(seen) == {"Bearer ghs_fake"}


async def test_github_failing_during_an_apply_is_a_refusal_not_a_crash(temp_db, monkeypatch):
    routes = _happy_routes()
    routes[("GET", f"{BASE}/contents/.gitignore")] = (500, {})
    _patch_transport(monkeypatch, routes)
    user, report = _seed(temp_db)
    with pytest.raises(ApplyError) as caught:
        await apply_fixes(report, user, ["gitignore-present"], dry_run=False, provider=_FakeProvider())
    assert caught.value.status == 502


async def _docker(text: str) -> str:
    plan = await DockerRootUserFixer().plan(
        _finding("docker-root-user-Dockerfile", file_path="Dockerfile"), _source({"Dockerfile": text})
    )
    return plan.patches[0].new_content


async def test_docker_user_goes_on_its_own_line_when_the_file_has_no_final_newline():
    assert "COPY . /app\nRUN useradd" in await _docker("FROM python:3.12\nCOPY . /app")


async def test_docker_user_never_splits_a_healthcheck():
    healthcheck = "HEALTHCHECK --interval=5s \\\n  CMD curl -f http://localhost/\n"
    out = await _docker(f'FROM python:3.12\nCMD ["app"]\n{healthcheck}')
    assert healthcheck in out
    assert out.index("USER appuser") < out.index('CMD ["app"]')


async def test_docker_user_lands_in_the_stage_that_ships():
    out = await _docker('FROM node:20 AS build\nCMD ["x"]\nFROM python:3.12\nCOPY . /app\n')
    assert out.index("USER appuser") > out.index("FROM python:3.12")


@pytest.mark.parametrize("config", [
    "const nextConfig = {};\n\nexport default nextConfig;\n",
    "module.exports = {};\n",
    "export default {}\n",
])
async def test_an_empty_one_line_next_config_stays_valid(config):
    plan = await SecurityHeaderFixer().plan(_finding("missing-csp"), _source({"next.config.mjs": config}))
    new = plan.patches[0].new_content
    assert "{};\n  async headers" not in new and "{}\n  async headers" not in new
    assert new.index("async headers()") < new.rindex("}")
    assert new.count("{") == new.count("}")


async def test_next_headers_go_in_the_exported_object_not_the_first_one():
    config = "const images = {\n  a: 1,\n};\nconst nextConfig = {\n  images,\n};\nexport default nextConfig;\n"
    plan = await SecurityHeaderFixer().plan(_finding("missing-csp"), _source({"next.config.mjs": config}))
    new = plan.patches[0].new_content
    assert new.index("async headers()") > new.index("const nextConfig")


async def test_ci_is_not_scaffolded_with_npm_ci_when_there_is_no_npm_lockfile():
    files = {"vercel.json": "{}", "package.json": '{"scripts": {"test": "jest"}}'}
    finding = _finding("repo-ci-configured")
    assert await CiScaffoldFixer().plan(finding, _source(files)) is None
    plan = await CiScaffoldFixer().plan(finding, _source({**files, "package-lock.json": "{}"}, ref="master"))
    assert "branches: [master]" in plan.patches[0].new_content


async def test_two_applies_at_once_open_one_pull_request(temp_db, monkeypatch):
    calls = _patch_transport(monkeypatch, _happy_routes())
    user, report = _seed(temp_db)
    results = await asyncio.gather(*(
        apply_fixes(report, user, ["gitignore-present"], dry_run=False, provider=_FakeProvider())
        for _ in range(2)
    ))
    assert calls.count(("POST", f"{BASE}/pulls")) == 1
    assert sorted(r.already_applied for r in results) == [False, True]


# --- "Fixed" has to mean it was checked --------------------------------------


async def test_a_dependency_is_not_called_fixed_when_the_database_was_unreachable(temp_db, monkeypatch, tmp_path):
    from remediation.verify import VerifyError, verify_finding
    from tests import test_remediation_verify as helpers

    finding = _finding("dependency-pypi-flask-0.1-requirements.txt",
                       file_path="requirements.txt", agent="repo-dependencies")
    user, report = helpers._seed(findings=[finding])
    (tmp_path / "requirements.txt").write_text("flask==0.1\n")
    helpers._fake_repo(monkeypatch, tmp_path)

    async def offline(self, client, deps):
        return None

    monkeypatch.setattr(DependenciesAgent, "_query_osv", offline)
    with pytest.raises(VerifyError) as caught:
        await verify_finding(report, user, finding.id, provider=_FakeProvider())
    assert caught.value.status == 502


# --- Never echo a discovered secret ------------------------------------------


async def test_a_risky_code_line_does_not_echo_the_secret_on_it(tmp_path):
    token = "ghp_" + "a1B2c3D4e5F6" * 3
    password = "correct-horse-battery"
    context = _repo(tmp_path, {"app.py": (
        f'requests.get(u, headers={{"Authorization": "Bearer {token}"}}, verify=False)\n'
        f'connect(password="{password}", verify=False)\n'
    )})
    dumped = (await PatternsAgent().run(context)).model_dump_json()
    assert "verify=False" in dumped
    assert token not in dumped and password not in dumped


async def test_a_short_docker_password_is_fully_masked(tmp_path):
    context = _repo(tmp_path, {"Dockerfile": "FROM a:1\nUSER x\nENV DB_PASSWORD=hunter2xyz\n"})
    dumped = (await ConfigAgent().run(context)).model_dump_json()
    assert "DB_PASSWORD" in dumped
    assert "hunt" not in dumped and "2xyz" not in dumped


# --- A hostile repository can't stall the server -----------------------------


def _tarball(path, members):
    with tarfile.open(path, "w:gz") as tar:
        for name, size in members:
            info = tarfile.TarInfo(f"octo-demo-abc/{name}")
            info.size = size
            tar.addfile(info, io.BytesIO(bytes(size)))


def test_files_too_big_to_extract_still_count_against_a_limit(tmp_path, monkeypatch):
    """A skipped file is still decompressed on the way past, so many copies of
    one huge blob cost CPU without ever touching the extraction limits."""
    monkeypatch.setattr(fetch, "MAX_INDIVIDUAL_FILE_BYTES", 1_000)
    monkeypatch.setattr(fetch, "MAX_TOTAL_SCANNED_BYTES", 50_000, raising=False)
    _tarball(tmp_path / "bomb.tar.gz", [(f"big{i}.txt", 10_000) for i in range(20)])
    (tmp_path / "out").mkdir()
    with pytest.raises(ValueError, match="too many/too large"):
        fetch._extract_tarball(tmp_path / "bomb.tar.gz", tmp_path / "out")


async def test_extraction_does_not_block_the_event_loop(monkeypatch):
    def slow(*args):
        time.sleep(0.4)

    monkeypatch.setattr(fetch, "_extract_tarball", slow)

    def handler(request):
        if "tarball" in request.url.path:
            return httpx.Response(200, content=b"x")
        return httpx.Response(200, json={"size": 1, "default_branch": "main"})

    worst = 0.0

    async def heartbeat():
        nonlocal worst
        while True:
            before = time.perf_counter()
            await asyncio.sleep(0.01)
            worst = max(worst, time.perf_counter() - before)

    beat = asyncio.create_task(heartbeat())
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        async with fetch.fetch_repo("octo", "demo", None, client):
            pass
    await asyncio.sleep(0.05)  # let the heartbeat measure what it just sat through
    beat.cancel()
    assert worst < 0.3


# --- Results that were simply wrong ------------------------------------------


async def _osv(tmp_path, files, vulnerable):
    def handler(request):
        queries = json.loads(request.content)["queries"]
        return httpx.Response(200, json={"results": [
            {"vulns": [{"id": "X"}]} if (q["package"]["name"], q["version"]) in vulnerable else {}
            for q in queries
        ]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        return await DependenciesAgent().run(_repo(tmp_path, files, client))


async def test_a_second_version_of_a_package_in_the_lockfile_is_checked(tmp_path):
    lock = json.dumps({"packages": {
        "node_modules/semver": {"version": "7.9.0"},
        "node_modules/a/node_modules/semver": {"version": "5.0.0"},
    }})
    result = await _osv(tmp_path, {"package-lock.json": lock}, {("semver", "5.0.0")})
    assert [f.title for f in result.findings] == ["Known-vulnerable dependency: semver@5.0.0"]


async def test_each_manifest_in_a_monorepo_is_checked(tmp_path):
    files = {"a/requirements.txt": "flask==3.1.0\n", "b/requirements.txt": "flask==0.1\n"}
    result = await _osv(tmp_path, files, {("flask", "0.1")})
    assert [f.file_path for f in result.findings] == ["b/requirements.txt"]


async def test_one_malformed_manifest_does_not_hide_the_others(tmp_path):
    files = {"fixtures/package.json": '["not an object"]', "requirements.txt": "flask==0.1\n"}
    result = await _osv(tmp_path, files, {("flask", "0.1")})
    assert result.error is None
    assert len(result.findings) == 1


async def test_circleci_counts_as_ci(tmp_path):
    result = await HygieneAgent().run(_repo(tmp_path, {".circleci/config.yml": "version: 2\n"}))
    ci = next(f for f in result.findings if f.id == "repo-ci-configured")
    assert ci.status == Status.PASS


@pytest.mark.parametrize("policy, status", [
    ("frame-ancestors 'none'", Status.PASS),
    ("default-src 'self'; frame-ancestors 'self'", Status.PASS),
    ("frame-ancestors *", Status.FAIL),
    ("default-src 'self'", Status.FAIL),
])
async def test_csp_frame_ancestors_counts_as_clickjacking_protection(mock_site, policy, status):
    async with mock_site({"/": (200, {"content-security-policy": policy}, "")}) as client:
        result = await HeadersAgent().run(ScanContext(url="https://example.com/", client=client))
    assert next(f for f in result.findings if f.id == "missing-x-frame-options").status == status


def _dns(monkeypatch, records):
    from agents import dns_email
    monkeypatch.setattr(dns_email, "_query_txt", lambda name: records.get(name, []))
    return dns_email.DNSAgent()


async def test_a_www_address_uses_its_domains_email_records(monkeypatch):
    agent = _dns(monkeypatch, {
        "example.com": ["v=spf1 -all"], "_dmarc.example.com": ["v=DMARC1; p=reject"],
    })
    result = await agent.run(ScanContext(url="https://www.example.com/", client=None))
    assert {f.id: f.status for f in result.findings} == {"spf-record": Status.PASS, "dmarc-record": Status.PASS}


@pytest.mark.parametrize("host, record, status", [
    ("example.com", "v=DMARC1; sp=none; p=reject", Status.PASS),
    ("app.example.com", "v=DMARC1; p=reject; sp=none", Status.WARN),
    ("app.example.com", "v=DMARC1; p=reject", Status.PASS),
])
async def test_dmarc_reads_the_policy_that_applies_to_the_host(monkeypatch, host, record, status):
    agent = _dns(monkeypatch, {"_dmarc.example.com": [record]})
    result = await agent.run(ScanContext(url=f"https://{host}/", client=None))
    assert next(f for f in result.findings if f.id == "dmarc-record").status == status


def test_the_summary_prompt_always_carries_the_worst_finding():
    from ai.prompts import build_analyst_messages, build_chat_messages, build_repo_analyst_messages
    from models import ScanReport

    passes = [Finding(id=f"p{i}", title="fine", category="c", severity=Severity.INFO, status=Status.PASS) for i in range(30)]
    worst = Finding(id="w", title="WORST-ONE", category="c", severity=Severity.CRITICAL, status=Status.FAIL)
    findings = [*passes, worst]
    report = ScanReport(url="u", scanned_at="t", duration_ms=1, score=1, grade="F", findings=findings)
    for messages in (
        build_analyst_messages("u", 1, "F", findings),
        build_repo_analyst_messages("u", 1, "F", findings),
        build_chat_messages(report, [], [], "q"),
    ):
        assert "WORST-ONE" in messages[1]["content"]


# --- Operations ---------------------------------------------------------------


def test_a_database_worker_that_died_while_idle_is_replaced(tmp_path, monkeypatch):
    import db
    import remote_db
    from tests.test_remote_db import local_connection_from_token

    remote_db.shutdown()
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://offline-fixture.invalid")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", str(tmp_path / "w.db"))
    monkeypatch.setenv("SENTINELS_DB_DRIVER", "libsql")
    monkeypatch.setattr(remote_db, "_native_connect", local_connection_from_token)
    try:
        conn = db.get_connection()
        process = conn.raw.worker.process
        conn.close()
        process.kill()
        process.join(5)
        conn = db.get_connection()
        assert conn.execute("SELECT 1").fetchone()[0] == 1
        conn.close()
    finally:
        remote_db.shutdown()


def test_the_pdf_budget_is_hidden_while_pdf_export_is_off(temp_db, monkeypatch):
    from budgeted_operations import get_usage
    from storage.users import sign_in

    user = sign_in(github_id=1, github_login="a", avatar_url=None, token_hash="h", expires_at="2099-01-01T00:00:00+00:00")
    monkeypatch.delenv("SENTINELS_PDF_ENABLED", raising=False)
    assert "pdf" not in get_usage(user)["budgets"]
    monkeypatch.setenv("SENTINELS_PDF_ENABLED", "1")
    assert "pdf" in get_usage(user)["budgets"]


def test_a_non_ascii_signature_is_refused_not_a_crash(monkeypatch):
    from fastapi.testclient import TestClient

    import main
    from auth.session import token_from_cookie

    monkeypatch.setenv("GITHUB_APP_WEBHOOK_SECRET", "s")
    response = TestClient(main.app, raise_server_exceptions=False).post(
        "/github/webhook", content=b"{}", headers={"x-hub-signature-256": b"sha256=\xff"})
    assert response.status_code == 401
    assert token_from_cookie("token.\u00ff", "secret") is None
