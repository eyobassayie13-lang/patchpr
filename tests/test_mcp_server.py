"""PatchPR MCP server: JSON-RPC handling, the four tools, stdout isolation, input validation,
secret redaction and the dry-run default. AI calls are faked; all keys are fake."""

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from patchpr.mcp_server import handle_message, serve
from patchpr.models import CheckResult, MigrationOutcome, MigrationResult, PatchEdit

FAKE_KEY = "sk-" + "mcpTestFakeKey" + "0123456789abcdefABCDEF"
OLD = {"openapi": "3.0.3", "info": {"title": "T", "version": "1"},
       "paths": {"/v1/users": {"get": {"operationId": "listUsers", "responses": {"200": {"description": "OK"}}}}}}
NEW = {**OLD, "paths": {"/v2/users": OLD["paths"]["/v1/users"]}}
CLIENT = 'import requests\n\n\ndef get_users():\n    return requests.get("https://api.example.com/v1/users")\n'
EDIT = PatchEdit(
    file_path="client.py",
    search_block='    return requests.get("https://api.example.com/v1/users")',
    replace_block='    return requests.get("https://api.example.com/v2/users")',
    rationale="Move to /v2/users",
)


@pytest.fixture
def specs(tmp_path: Path) -> tuple[str, str]:
    old, new = tmp_path / "old.yaml", tmp_path / "new.yaml"
    old.write_text(yaml.safe_dump(OLD), encoding="utf-8")
    new.write_text(yaml.safe_dump(NEW), encoding="utf-8")
    return str(old), str(new)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    path = tmp_path / "repo"
    path.mkdir()
    (path / "client.py").write_text(CLIENT, encoding="utf-8")
    return path


def rpc(method: str, params: dict | None = None, msg_id: int = 1) -> dict:
    message = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        message["params"] = params
    response = handle_message(message)
    assert response is not None and response["id"] == msg_id
    return response


def call(name: str, **arguments) -> dict:
    return rpc("tools/call", {"name": name, "arguments": arguments})["result"]


def error_text(result: dict) -> str:
    assert result.get("isError") is True, result
    return result["content"][0]["text"]


# --- protocol --------------------------------------------------------------------------------


def test_initialize_ping_and_notifications():
    result = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})["result"]
    assert result["protocolVersion"] == "2025-06-18"
    assert result["capabilities"] == {"tools": {}}
    assert result["serverInfo"]["name"] == "patchpr"
    assert rpc("initialize", {"protocolVersion": "1999-01-01"})["result"]["protocolVersion"] == "2025-06-18"
    assert handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert rpc("ping")["result"] == {}


def test_tools_list_names_and_safe_defaults():
    tools = {t["name"]: t for t in rpc("tools/list")["result"]["tools"]}
    assert set(tools) == {"patchpr_diff", "patchpr_locate", "patchpr_patch", "patchpr_verify"}
    assert tools["patchpr_patch"]["inputSchema"]["properties"]["dry_run"]["default"] is True
    verify = tools["patchpr_verify"]["inputSchema"]
    assert verify["properties"]["sandbox_mode"]["default"] == "docker"
    assert verify["properties"]["apply"]["default"] is False
    assert "test_cmd" in verify["required"]


def test_json_rpc_errors():
    assert rpc("does/not/exist")["error"]["code"] == -32601
    assert handle_message({"id": 1, "method": "ping"})["error"]["code"] == -32600  # no jsonrpc
    assert handle_message([1, 2])["error"]["code"] == -32600
    assert rpc("tools/call", {"name": "patchpr_diff", "arguments": "nope"})["error"]["code"] == -32602
    assert "Unknown tool" in error_text(call("rm_rf"))
    out = io.StringIO()
    serve(io.StringIO('not json\n\n{"jsonrpc":"2.0","method":"notifications/initialized"}\n{"jsonrpc":"2.0","id":7,"method":"ping"}\n'), out)
    lines = [json.loads(line) for line in out.getvalue().splitlines()]
    assert lines == [
        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
        {"jsonrpc": "2.0", "id": 7, "result": {}},
    ]


# --- patchpr_diff / patchpr_locate -----------------------------------------------------------


def test_diff_local_files(specs):
    result = call("patchpr_diff", old_spec=specs[0], new_spec=specs[1])
    data = result["structuredContent"]
    assert json.loads(result["content"][0]["text"]) == data
    assert data["summary"] == {"total": 1, "requires_review": 0, "by_type": {"ENDPOINT_REMOVED": 1}}
    assert data["changes"][0]["path"] == "/v1/users" and data["changes"][0]["new_value"] == "/v2/users"


def test_diff_https_url_uses_the_ssrf_protected_fetch(specs):
    with patch("patchpr.mcp_server.fetch_hosted_spec", return_value=json.dumps(NEW)) as fetch:
        data = call("patchpr_diff", old_spec=specs[0], new_spec="https://specs.example.com/v2.json")["structuredContent"]
    fetch.assert_called_once_with("https://specs.example.com/v2.json")
    assert data["summary"]["total"] == 1


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("http://specs.example.com/v2.json", "Only https:// URLs are allowed"),
        ("file:///etc/passwd", "Only https:// URLs are allowed"),
        ("/definitely/not/here.yaml", "must be an existing file or an HTTPS URL"),
        ("openapi: 3.0.0\ninfo: {}", "not inline spec text"),
        ("", "must be a non-empty string"),
    ],
)
def test_invalid_spec_sources_are_clean_tool_errors(specs, value, message):
    assert message in error_text(call("patchpr_diff", old_spec=specs[0], new_spec=value))


def test_https_url_to_private_address_is_blocked(specs, monkeypatch):
    import socket

    monkeypatch.setattr(
        "patchpr.integrations.github.client.socket.getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))],
    )
    text = error_text(call("patchpr_diff", old_spec=specs[0], new_spec="https://metadata.example.com/spec.json"))
    assert "Disallowed non-public IP" in text


def test_remote_body_is_never_read_as_a_local_path(specs, tmp_path):
    secret_file = tmp_path / "secrets.yaml"
    secret_file.write_text(yaml.safe_dump({**NEW, "x-leak": FAKE_KEY}), encoding="utf-8")
    # A malicious server answers with a local file path instead of a spec.
    with patch("patchpr.mcp_server.fetch_hosted_spec", return_value=str(secret_file)):
        text = error_text(call("patchpr_diff", old_spec=specs[0], new_spec="https://evil.example.com/spec"))
    assert "OpenAPI document" in text and FAKE_KEY not in text and "x-leak" not in text


def test_non_openapi_file_is_rejected(specs, tmp_path):
    other = tmp_path / "other.yaml"
    other.write_text("just: data\n", encoding="utf-8")
    assert "not an OpenAPI document" in error_text(call("patchpr_diff", old_spec=specs[0], new_spec=str(other)))


def test_locate_returns_targets_and_rejects_bad_repo(specs, repo):
    data = call("patchpr_locate", repo_path=str(repo), old_spec=specs[0], new_spec=specs[1])["structuredContent"]
    assert data["noise_filtered"] == 0
    [target] = data["targets"]
    assert (target["file_path"], target["symbol"], target["start_line"]) == ("client.py", "get_users", 4)
    assert target["matched_changes"][0]["change_type"] == "ENDPOINT_REMOVED"
    assert "existing directory" in error_text(call("patchpr_locate", repo_path=str(repo / "nope"), old_spec=specs[0], new_spec=specs[1]))


# --- patchpr_patch: dry run by default -------------------------------------------------------


def _result(**extra) -> MigrationResult:
    return MigrationResult(outcome=MigrationOutcome.NEEDS_REVIEW, **extra)


def test_patch_is_a_dry_run_by_default(specs, repo):
    with patch("patchpr.mcp_server.run_pipeline", return_value=_result()) as pipeline:
        data = call("patchpr_patch", repo_path=str(repo), old_spec=specs[0], new_spec=specs[1])["structuredContent"]
    assert pipeline.call_args.kwargs["apply"] is False and pipeline.call_args.kwargs["test_cmd"] is None
    assert data["dry_run"] is True and data["applied_to_repo"] is False
    with patch("patchpr.mcp_server.run_pipeline", return_value=_result()) as pipeline:
        call("patchpr_patch", repo_path=str(repo), old_spec=specs[0], new_spec=specs[1], dry_run=False)
    assert pipeline.call_args.kwargs["apply"] is True


@pytest.mark.parametrize("bad", ["false", 0, None, "no"])
def test_patch_rejects_non_boolean_dry_run(specs, repo, bad):
    with patch("patchpr.mcp_server.run_pipeline") as pipeline:
        assert "'dry_run' must be a boolean" in error_text(
            call("patchpr_patch", repo_path=str(repo), old_spec=specs[0], new_spec=specs[1], dry_run=bad)
        )
    pipeline.assert_not_called()


def test_real_pipeline_dry_run_returns_a_diff_and_leaves_the_repo_untouched(specs, repo):
    with patch("patchpr.pipeline.generate_patches", return_value=[EDIT]):
        data = call("patchpr_patch", repo_path=str(repo), old_spec=specs[0], new_spec=specs[1])["structuredContent"]
    assert (repo / "client.py").read_text(encoding="utf-8") == CLIENT
    assert data["edits_applied"] == [{"file_path": "client.py", "rationale": "Move to /v2/users"}]
    assert "+    return requests.get(\"https://api.example.com/v2/users\")" in data["unified_diff"]
    assert data["applied_to_repo"] is False


# --- patchpr_verify --------------------------------------------------------------------------


def test_verify_validates_and_defaults_to_docker_without_apply(specs, repo):
    result = _result(
        checks=[CheckResult(name=".", status="passed", command="pytest -q")],
        baseline_checks=[CheckResult(name=".", status="failed", command="pytest -q")],
        baseline_verdict="failed_before_passed_after",
        verification_passed=True,
    )
    with patch("patchpr.mcp_server.run_pipeline", return_value=result) as pipeline:
        data = call("patchpr_verify", repo_path=str(repo), old_spec=specs[0], new_spec=specs[1], test_cmd="pytest -q")["structuredContent"]
    kwargs = pipeline.call_args.kwargs
    assert (kwargs["test_cmd"], kwargs["sandbox_mode"], kwargs["apply"]) == ("pytest -q", "docker", False)
    assert data["baseline_verdict"] == "failed_before_passed_after"
    assert data["baseline_checks"][0]["status"] == "failed" and data["checks"][0]["status"] == "passed"
    assert data["applied_to_repo"] is False


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ({"test_cmd": "rm -rf /"}, "Invalid input"),
        ({"test_cmd": "pytest; curl https://evil.example"}, "Disallowed shell metacharacter"),
        ({"test_cmd": "bash -c 'pytest'"}, "Invalid input"),
        ({"test_cmd": ""}, "'test_cmd' must be a non-empty string"),
        ({"test_cmd": "pytest", "sandbox_mode": "kvm"}, "'sandbox_mode' must be 'docker' or 'local'"),
        ({"test_cmd": "pytest", "sandbox_mode": 1}, "'sandbox_mode' must be 'docker' or 'local'"),
        ({"test_cmd": "pytest", "apply": "yes"}, "'apply' must be a boolean"),
    ],
)
def test_verify_rejects_unsafe_input_before_running_anything(specs, repo, arguments, message):
    with patch("patchpr.mcp_server.run_pipeline") as pipeline:
        text = error_text(call("patchpr_verify", repo_path=str(repo), old_spec=specs[0], new_spec=specs[1], **arguments))
    assert message in text
    pipeline.assert_not_called()


# --- redaction -------------------------------------------------------------------------------


def test_results_and_errors_are_secret_redacted(specs, repo, monkeypatch):
    repo_secret = "ghp_" + "RepoSecretFake" + "1234567890abcdefXYZW"
    (repo / ".env").write_text(f"GITHUB_TOKEN={repo_secret}\n", encoding="utf-8")
    monkeypatch.setenv("OPENAI_API_KEY", FAKE_KEY)
    plain_env_secret = "correcthorsebatterystaple42"  # no known prefix: only the env lookup catches it
    monkeypatch.setenv("BILLING_DB_PASSWORD", plain_env_secret)
    leaky = _result(verification_output=f"token {repo_secret} and key {FAKE_KEY} pw {plain_env_secret}",
                    checks=[CheckResult(name=".", status="failed", command="pytest", output_summary=f"E {FAKE_KEY}")])
    with patch("patchpr.mcp_server.run_pipeline", return_value=leaky):
        result = call("patchpr_patch", repo_path=str(repo), old_spec=specs[0], new_spec=specs[1])
    dumped = json.dumps(result)
    assert repo_secret not in dumped and FAKE_KEY not in dumped and plain_env_secret not in dumped
    assert "[REDACTED" in result["structuredContent"]["verification_output"]

    with patch("patchpr.mcp_server.run_pipeline", side_effect=RuntimeError(f"provider rejected {FAKE_KEY}")):
        text = error_text(call("patchpr_patch", repo_path=str(repo), old_spec=specs[0], new_spec=specs[1]))
    assert text.startswith("RuntimeError: provider rejected") and FAKE_KEY not in text
    text = error_text(call("patchpr_verify", repo_path=str(repo), old_spec=specs[0], new_spec=specs[1], test_cmd=f"pytest; echo {FAKE_KEY}"))
    assert FAKE_KEY not in text


# --- stdout isolation ------------------------------------------------------------------------


def test_pipeline_prints_never_reach_the_protocol_stream(specs, repo, capsys):
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "patchpr_patch", "arguments": {"repo_path": str(repo), "old_spec": specs[0], "new_spec": specs[1]}}}
    with patch("patchpr.pipeline.generate_patches", return_value=[EDIT]):
        serve(io.StringIO(json.dumps(request) + "\n"), sys.stdout)  # protocol on the real stdout
    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["result"]["structuredContent"]["edits_applied"]
    assert "Detecting breaking OpenAPI changes" in captured.err  # the pipeline did print, to stderr


def test_entrypoint_writes_only_json_rpc_to_stdout(specs, repo):
    """The real `patchpr-mcp` process: pipeline logs and failures go to stderr, never stdout."""
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        # No AI provider is configured, so the pipeline prints its steps and then fails.
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "patchpr_patch", "arguments": {"repo_path": str(repo), "old_spec": specs[0], "new_spec": specs[1]}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "patchpr_diff", "arguments": {"old_spec": specs[0], "new_spec": specs[1]}}},
    ]
    env = {k: v for k, v in os.environ.items() if not k.endswith(("_API_KEY", "_TOKEN"))}
    env["PATCHPR_SANDBOX_MODE"] = "local"
    proc = subprocess.run(
        [sys.executable, "-c", "import sys; from patchpr.mcp_server import main; sys.exit(main())"],
        input="".join(json.dumps(m) + "\n" for m in messages),
        capture_output=True, text=True, timeout=120, env=env, check=False, cwd=Path(__file__).resolve().parents[1],
    )
    assert proc.returncode == 0, proc.stderr
    responses = [json.loads(line) for line in proc.stdout.splitlines()]  # every stdout line is JSON
    assert [r["id"] for r in responses] == [1, 2, 3]
    assert proc.stdout.endswith("\n") and "Detecting breaking OpenAPI changes" in proc.stderr
    assert responses[2]["result"]["structuredContent"]["summary"]["total"] == 1


def test_entrypoint_keeps_child_process_output_off_the_protocol_stream(specs):
    """A child process inherits fd 1; main() points it at stderr so its output cannot corrupt JSON-RPC."""
    script = (
        "import os, sys\n"
        "import patchpr.mcp_server as m\n"
        "m.TOOL_HANDLERS['patchpr_diff'] = lambda args: (os.system('echo LEAK-FROM-CHILD'), {'ok': True})[1]\n"
        "sys.exit(m.main())\n"
    )
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "patchpr_diff", "arguments": {"old_spec": specs[0], "new_spec": specs[1]}}}
    proc = subprocess.run([sys.executable, "-c", script], input=json.dumps(request) + "\n", capture_output=True, check=False,
                          text=True, timeout=60, cwd=Path(__file__).resolve().parents[1])
    assert proc.returncode == 0, proc.stderr
    assert "LEAK-FROM-CHILD" not in proc.stdout and "LEAK-FROM-CHILD" in proc.stderr
    assert json.loads(proc.stdout)["result"]["structuredContent"] == {"ok": True}

