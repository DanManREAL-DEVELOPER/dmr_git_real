"""Disposable repositories and the real SDK request handler when installed."""
from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import uuid

import pytest

from test_adversarial_safety import git, repo
import gitreal
import gitreal_mcp as adapter


def snapshot(*roots):
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
            for root in roots for p in root.rglob("*") if p.is_file()}


@pytest.fixture
def dispatch():
    types = pytest.importorskip("mcp.types")
    assert adapter._HAVE_MCP
    handler = adapter.mcp._mcp_server.request_handlers[types.CallToolRequest]

    def call(name, **arguments):
        params = types.CallToolRequestParams(name=name, arguments=arguments)
        result = asyncio.run(handler(types.CallToolRequest(method="tools/call", params=params))).root
        if result.isError:
            return {"rejected": True}
        return json.loads(result.content[0].text)

    return call


def test_implicit_and_explicit_roots(repo, monkeypatch, dispatch):
    monkeypatch.chdir(repo)
    (repo / "new.txt").write_bytes(b"candidate\n")
    git(repo, "add", "new.txt")
    before = snapshot(repo)
    missing = dispatch("git_real_status", path=str(repo), operation="fast_forward", target="refs/heads/main")
    assert missing["error"] == "REQUEST_ID_REQUIRED"
    assert missing["requested_action"]["decision"] == "BLOCK"
    assert "ALLOW" not in json.dumps(missing)
    implied = dispatch("git_real_status")
    assert implied["path_defaulted"] and implied["actions"]
    assert all(not action["safe"] and action["decision"] == "BLOCK" for action in implied["actions"].values())
    assert dispatch("is_safe_to_commit")["decision"] == "BLOCK"
    assert dispatch("is_safe_to_discard", operation="clean_untracked")["decision"] == "BLOCK"
    assert not dispatch("gitignore_add", pattern="cache/")["ok"]
    assert dispatch("git_real_status", operation="create_branch", target="refs/heads/temp",
                    request_id=uuid.uuid4().hex)["read_complete"] is False
    assert dispatch("is_safe_to_commit", repo=str(repo / "missing")) == {"rejected": True}
    assert dispatch("gitignore_add", repo=str(repo), pattern="cache/") == {"rejected": True}
    allowed = dispatch("is_safe_to_commit", path=str(repo))
    assert allowed["decision"] == "ALLOW" and allowed["safe"] is True
    assert Path(allowed["root"]).resolve() == repo.resolve()
    assert snapshot(repo) == before


@pytest.mark.parametrize("bad", ["", "  ", None, 2, False, ["."], {}, "a\x00b"])
def test_malformed_arguments_cannot_write(repo, bad, dispatch, monkeypatch):
    monkeypatch.chdir(repo)
    before = snapshot(repo)
    assert dispatch("gitignore_add", path=bad, pattern="cache/") == {"rejected": True}
    assert dispatch("is_safe_to_commit", path=bad) == {"rejected": True}
    assert dispatch("git_real_status", path=bad) == {"rejected": True}
    assert dispatch("git_real_fleet", root=bad) == {"rejected": True}
    assert snapshot(repo) == before


def test_literal_path_only_writes_to_intended_repository(repo, monkeypatch, dispatch):
    monkeypatch.chdir(repo)
    literal = repo / "null"
    literal.mkdir()
    git(literal, "init", "-q", "-b", "main")
    before = snapshot(repo)
    assert dispatch("gitignore_add", path="null", pattern="cache/")["ok"] is True
    now = snapshot(repo)
    assert now.pop(str(literal / ".gitignore")) and now == before
    assert (literal / ".gitignore").read_text() == "cache/\n"
    assert not (repo / ".gitignore").exists()


def test_ref_checks_are_read_only_and_bound_to_current_inputs(repo, dispatch):
    def status(target, **opts):
        prior = snapshot(repo)
        result = dispatch("git_real_status", path=str(repo), operation="create_branch",
                          target=target, request_id=uuid.uuid4().hex, **opts)
        assert snapshot(repo) == prior
        return result["requested_action"]

    target = "refs/heads/temporary"
    good = status(target)
    assert good["safe"] and good["decision"] == "ALLOW"
    assert status("refs/tags/wrong")["decision"] == "BLOCK"
    assert status("refs/heads/other", expected_binding=good["input_binding"])["decision"] == "BLOCK"
    (repo / "changed.txt").write_bytes(b"changed\n")
    assert status(target, expected_binding=good["input_binding"])["decision"] == "BLOCK"
    assert git(repo, "branch", "--list", "temporary").stdout == ""


@pytest.mark.parametrize("module", ["adapter", "engine"])
def test_changed_sources_deny_ignore_and_commit(repo, dispatch, monkeypatch, module):
    (repo / "tracked.txt").write_bytes(b"update\n")
    git(repo, "add", "tracked.txt")
    before = snapshot(repo)
    if module == "adapter":
        monkeypatch.setattr(adapter, "_ADAPTER_SOURCE_SHA256", "old")
    else:
        monkeypatch.setattr(gitreal, "ENGINE_SOURCE_SHA256", "old")
    blocked = dispatch("is_safe_to_commit", path=str(repo))
    assert not blocked["read_complete"] and blocked["decision"] == "BLOCK"
    assert not dispatch("gitignore_add", path=str(repo), pattern="cache/")["ok"]
    assert snapshot(repo) == before


def test_cli_without_an_explicit_repository_is_diagnostic_only(repo):
    before = snapshot(repo)
    cmd = [sys.executable, gitreal.__file__, "--quick", "--json"]
    result = json.loads(subprocess.check_output(cmd, cwd=repo, text=True))
    assert result["path_defaulted"] and result["actions"]
    assert all(action["decision"] == "BLOCK" for action in result["actions"].values())
    for extra in (["--operation", "commit_index"], [str(repo), "--operation", "fast_forward", "--target", "refs/heads/main"]):
        result = subprocess.run(cmd + extra, cwd=repo, capture_output=True)
        assert result.returncode == 2 and b"ALLOW" not in result.stdout
    assert snapshot(repo) == before


def test_reviewed_artifacts_only_apply_after_commit(repo):
    assert not gitreal.artifact_hint("src/target")
    assert gitreal.artifact_hint("src/target/object.txt")
    rule = repo / ".gitreal-reviewed-artifacts"
    rule.write_bytes(b"docs/vendor/credits.txt\n")
    item = repo / "docs/vendor/credits.txt"
    item.parent.mkdir(parents=True)
    item.write_bytes(b"credits\n")
    git(repo, "add", rule.name, "docs/vendor/credits.txt")

    def check():
        state = gitreal.build_state(gitreal.GitRepo(str(repo)), {"quick": True})
        return state["actions"]["commit_index"]["decision"]

    assert check() == "BLOCK"
    git(repo, "commit", "-qm", "review one path", "--", rule.name)
    assert check() == "ALLOW"
    other = item.parent / "new.txt"
    other.write_bytes(b"unreviewed\n")
    git(repo, "add", "docs/vendor/new.txt")
    assert check() == "BLOCK"


@pytest.mark.parametrize("metadata", ["--git-common-dir", "index"])
def test_git_reported_path_keeps_aliases_blocked(repo, monkeypatch, metadata):
    original = gitreal._ref_read

    def with_alias(owner, *args, **kwargs):
        value = original(owner, *args, **kwargs)
        if args[-1] == metadata:
            # Same location, noncanonical spelling. Separator translation must preserve it.
            return value.replace("/.git", "/./.git")
        return value

    monkeypatch.setattr(gitreal, "_ref_read", with_alias)
    before = snapshot(repo)
    action = adapter.get_status(str(repo), "create_branch", "refs/heads/tmp", uuid.uuid4().hex)["requested_action"]
    assert action["decision"] == "BLOCK" and not action["safe"]
    assert "canonical" in " ".join(action["reasons"])
    assert snapshot(repo) == before


def test_initial_push_checks_local_refs_only(repo):
    git(repo, "remote", "add", "origin", "https://example.invalid/offline.git")
    before = snapshot(repo)
    def check(operation):
        return adapter.get_status(str(repo), operation, "refs/heads/main", uuid.uuid4().hex)["requested_action"]
    assert check("push_origin")["decision"] == "BLOCK"
    first = check("push_origin_initial")
    assert first["decision"] == "ALLOW" and first["tracking_state"] == "ABSENT_LOCAL_REF"
    assert first["remote_verified"] is False
    assert snapshot(repo) == before


def test_health_and_free_wall_without_the_addon(tmp_path, monkeypatch):
    import http.client
    import http.server
    import threading
    from types import SimpleNamespace
    source = tmp_path / "gitreal.py"
    source.write_bytes(Path(gitreal.__file__).read_bytes())
    monkeypatch.setattr(gitreal, "__file__", str(source))
    state = {"read_complete": True, "read_errors": [], "repos": [], "totals": {"repos": 0}}
    handler = gitreal.make_fleet_handler(SimpleNamespace(get_state=lambda: state, interval=4))
    with http.server.HTTPServer(("127.0.0.1", 0), handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        def get(path, **headers):
            client = http.client.HTTPConnection(*server.server_address, timeout=5)
            try:
                client.request("GET", path, headers=headers)
                reply = client.getresponse()
                assert reply.getheader("Cache-Control") == "no-store"
                return reply.status, reply.read()
            finally:
                client.close()
        try:
            assert get("/api/health")[0] == 200
            assert get("/api/fleet-addon", Origin="https://example.invalid")[0] == 403
            assert json.loads(get("/api/fleet-addon")[1]) == {"active": False}
            assert get("/app/main.mjs")[0] == 404
            assert b"const EMBEDDED=" in get("/")[1]
            state["read_complete"] = False
            assert get("/api/health")[0] == 503
            state["read_complete"] = True
            source.write_bytes(b"# changed source\n")
            code, data = get("/api/health")
            assert code == 503 and json.loads(data)["reason"] == "stale_source"
        finally:
            server.shutdown()
            thread.join()


def test_shared_ignore_file_is_refused(repo, dispatch):
    """The caller owns the selected repository only."""
    sibling = repo.parent / (repo.name + "-other")
    sibling.mkdir()
    original = sibling / "settings"
    original.write_bytes(b"# shared\n")
    shared = repo / ".gitignore"
    try:
        shared.hardlink_to(original)
    except (OSError, NotImplementedError):
        pytest.skip("This filesystem does not support hard links")
    before = snapshot(repo, sibling)
    assert dispatch("gitignore_add", path=str(repo), pattern="cache/")["ok"] is False
    assert snapshot(repo, sibling) == before


def test_request_and_repository_binding(repo, dispatch):
    def request(folder, **extra):
        return dispatch("git_real_status", operation="create_branch",
                        target="refs/heads/isolated", path=str(folder), **extra)

    second = repo.parent / (repo.name + "-second")
    second.mkdir()
    git(second, "init", "-q", "-b", "main")
    git(second, "-c", "user.name=Safety regression", "-c", "user.email=safety@example.invalid", "commit", "-q", "--allow-empty", "-m", "second")
    before = snapshot(repo, second)
    for invalid in (None, "", " ", 7, True, {}):
        assert request(repo, request_id=invalid) == {"rejected": True}
    nonce = uuid.uuid4().hex
    first = request(repo, request_id=nonce)
    action = first["requested_action"]
    assert first["request_id"] == nonce and first["publication_id"]
    assert Path(first["root"]).resolve() == repo.resolve()
    assert action["safe"] and action["decision"] == "ALLOW"
    next_id = uuid.uuid4().hex
    other = request(second, request_id=next_id, expected_binding=action["input_binding"])
    assert other["request_id"] == next_id and other["publication_id"] != first["publication_id"]
    assert other["requested_action"]["decision"] == "BLOCK"
    assert snapshot(repo, second) == before
