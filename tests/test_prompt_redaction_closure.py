"""Phase 1 security-closure tests: scan limits fail closed, environment-provided credentials,
and redaction at every provider boundary (captured on the wire, not at the prompt builder).

All credentials are fake and built by concatenation.
"""

import os
import sys
from pathlib import Path

import httpx
import pytest

from patchpr import redaction, verifier
from patchpr.models import (
    BreakingChange,
    ChangeType,
    CodeTarget,
    PatchBatch,
    PatchEdit,
    ProviderCredentials,
)
from patchpr.patcher import _invoke_gemini, _invoke_groq, generate_patches
from patchpr.redaction import scan_repository_secrets
from patchpr.verifier import verify_in_sandbox

FAKE_DB_PASS = "FakeDbPass-" + "0101x"
FAKE_URL_PASS = "FakeUrlPass-" + "0202x"
FAKE_STRIPE = "sk_" + "live_" + "FAKE0101fake2222FAKE3333"
FAKE_AKIA = "AKIA" + "FAKEFAKEFAKE0101"
FAKE_NET_PASS = "FakeNetPass-" + "0303x"
FAKE_TS_PASS = "FakeTsPass-" + "0404x"
FAKE_ENV_PASS = "FakeEnvPass-" + "0505x"
FAKE_ALL = (FAKE_DB_PASS, FAKE_URL_PASS, FAKE_STRIPE, FAKE_AKIA, FAKE_NET_PASS, FAKE_TS_PASS)

RAW_PROMPT = (
    "TARGET SNIPPET:\n"
    f'DB_PASS = "{FAKE_DB_PASS}"\n'
    f'DATABASE_URL = "postgresql://app:{FAKE_URL_PASS}@db.internal:5432/app"\n'
    f'STRIPE_KEY = "{FAKE_STRIPE}"\n'
    f'AWS_ACCESS_KEY_ID = "{FAKE_AKIA}"\n'
    'API_BASE = "https://api.example.com/v1"\n'
    "FAILURE OUTPUT:\n"
    f'{{"ConnectionStrings": {{"Default": "Server=db;User Id=sa;Password={FAKE_NET_PASS};"}}}}\n'
    f'export const config = {{ dbHost: "db", dbPass: "{FAKE_TS_PASS}" }};\n'
)
GROQ_OK = {"choices": [{"message": {"content": '{"edits": []}'}}]}
GEMINI_OK = {
    "candidates": [
        {"content": {"role": "model", "parts": [{"text": '{"edits": []}'}]}, "finishReason": "STOP"}
    ]
}


# --------------------------------------------------------------------------- helpers


def _change() -> BreakingChange:
    return BreakingChange(
        change_type=ChangeType.RESPONSE_FIELD_RENAMED, method="GET", path="/x", summary="x"
    )


def _target(snippet: str, file_path: str = "client.py") -> CodeTarget:
    return CodeTarget(
        file_path=file_path,
        language="python",
        symbol_name="f",
        start_line=1,
        end_line=max(1, snippet.count("\n")),
        imports_header="",
        snippet=snippet,
        matched_changes=[_change()],
    )


def _assert_clean(payload: str) -> None:
    leaked = [s for s in FAKE_ALL if s in payload]
    assert not leaked, f"fake credentials reached the provider: {leaked}"


class WireCapture:
    """Replaces the network with httpx.MockTransport so the exact serialized request is seen."""

    def __init__(self, groq_status: int = 200, gemini_status: int = 200) -> None:
        self.requests: list[tuple[str, str]] = []
        self.groq_status = groq_status
        self.gemini_status = gemini_status

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8")
        self.requests.append((request.url.host, body))
        if "googleapis" in request.url.host:
            if self.gemini_status != 200:
                return httpx.Response(
                    self.gemini_status, json={"error": {"code": 503, "status": "UNAVAILABLE", "message": "x"}}
                )
            return httpx.Response(200, json=GEMINI_OK)
        if self.groq_status != 200:
            return httpx.Response(self.groq_status, text="503 Service Unavailable")
        return httpx.Response(200, json=GROQ_OK)

    def hosts(self) -> set[str]:
        return {h for h, _ in self.requests}


@pytest.fixture
def wire(monkeypatch: pytest.MonkeyPatch) -> WireCapture:
    capture = WireCapture()
    monkeypatch.setattr(httpx, "HTTPTransport", lambda *a, **k: httpx.MockTransport(capture.handler))
    monkeypatch.setattr("time.sleep", lambda s: None)
    for var in ("PATCHPR_MODEL", "PATCHPR_BASE_URL", "OPENAI_BASE_URL"):
        monkeypatch.delenv(var, raising=False)
    from patchpr.patcher import reset_sticky_model

    reset_sticky_model()
    return capture


def _creds(provider: str, allow_fallback: bool = False) -> ProviderCredentials:
    return ProviderCredentials(
        groq_key="fake-groq-key-" + "0000",
        gemini_key="fake-gemini-key-" + "0000",
        provider=provider,
        allow_fallback=allow_fallback,
    )


# ------------------------------------------------------- 3. every provider boundary


@pytest.mark.parametrize("provider", ["groq", "gemini"])
def test_first_attempt_and_retry_payloads_on_the_wire_are_redacted(wire: WireCapture, provider: str):
    """Real request bytes from the Groq HTTP client and the google-genai SDK, via generate_patches."""
    target = _target(RAW_PROMPT)
    generate_patches([_change()], [target], creds=_creds(provider))  # first attempt
    generate_patches([_change()], [target], creds=_creds(provider), error_context=RAW_PROMPT)  # retry

    assert len(wire.requests) == 2
    for _, body in wire.requests:
        _assert_clean(body)
        assert "API_BASE" in body  # the capture really contains the prompt
    expected_host = "api.groq.com" if provider == "groq" else "generativelanguage.googleapis.com"
    assert wire.hosts() == {expected_host}


def test_groq_boundary_redacts_even_when_called_directly(wire: WireCapture):
    """The provider function itself redacts; it does not rely on the prompt builder."""
    _invoke_groq(RAW_PROMPT, creds=_creds("groq"))
    assert len(wire.requests) == 1
    _assert_clean(wire.requests[0][1])
    assert "API_BASE" in wire.requests[0][1]


def test_gemini_sdk_boundary_redacts_even_when_called_directly(wire: WireCapture):
    from google import genai

    client = genai.Client(
        api_key="fake-gemini-key-0000",
        http_options={"httpx_client": httpx.Client(transport=httpx.HTTPTransport())},
    )
    _invoke_gemini(client, "gemini-3.8-flash", RAW_PROMPT, creds=_creds("gemini"))
    assert len(wire.requests) == 1
    _assert_clean(wire.requests[0][1])
    assert "API_BASE" in wire.requests[0][1]


def test_groq_to_gemini_fallback_payloads_are_redacted(wire: WireCapture):
    wire.groq_status = 503
    generate_patches([_change()], [_target(RAW_PROMPT)], creds=_creds("groq", allow_fallback=True))

    assert wire.hosts() == {"api.groq.com", "generativelanguage.googleapis.com"}
    for _, body in wire.requests:
        _assert_clean(body)


def test_gemini_to_groq_fallback_payloads_are_redacted(wire: WireCapture):
    wire.gemini_status = 503
    generate_patches([_change()], [_target(RAW_PROMPT)], creds=_creds("gemini", allow_fallback=True))

    assert wire.hosts() == {"api.groq.com", "generativelanguage.googleapis.com"}
    for _, body in wire.requests:
        _assert_clean(body)


def test_injected_client_paths_receive_redacted_prompt():
    """Callable clients and objects exposing generate_content(prompt) are boundaries too."""
    seen: list[str] = []

    class LegacyClient:
        def generate_content(self, prompt: str) -> PatchBatch:
            seen.append(prompt)
            return PatchBatch(edits=[])

    def callable_client(prompt: str) -> PatchBatch:
        seen.append(prompt)
        return PatchBatch(edits=[])

    for client in (LegacyClient(), callable_client):
        _invoke_gemini(client, "gemini-3.8-flash", RAW_PROMPT, creds=_creds("gemini"))
    assert len(seen) == 2
    for prompt in seen:
        _assert_clean(prompt)
        assert "API_BASE" in prompt


# ------------------------------------------------------------- 1. scan limits


def test_scan_reports_file_count_limit(tmp_path: Path):
    for i in range(5):
        (tmp_path / f"m{i}.py").write_text("x = 1\n", encoding="utf-8")

    at_limit = scan_repository_secrets(tmp_path, max_files=5)
    over_limit = scan_repository_secrets(tmp_path, max_files=4)

    assert at_limit.complete and at_limit.files_scanned == 5
    assert not over_limit.complete
    assert any("file limit of 4" in r for r in over_limit.incomplete_reasons)


def test_scan_reports_file_size_limit_without_leaking_values(tmp_path: Path):
    (tmp_path / "small.py").write_text(f'DB_PASS = "{FAKE_DB_PASS}"\n', encoding="utf-8")
    (tmp_path / "big.json").write_text('{"k": "' + "a" * 500 + '"}', encoding="utf-8")

    scan = scan_repository_secrets(tmp_path, max_file_bytes=100)

    assert not scan.complete
    assert any("larger than 100 bytes" in r for r in scan.incomplete_reasons)
    assert FAKE_DB_PASS in scan.values  # the files that were scanned still contribute
    assert all(FAKE_DB_PASS not in r for r in scan.incomplete_reasons)


def test_scan_flags_symlinks_escaping_repo_but_not_contained_ones(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "host_secret.txt"
    outside.write_text("anything\n", encoding="utf-8")
    (repo / "real.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "inside_link.py").symlink_to("real.py")
    assert scan_repository_secrets(repo).complete

    (repo / "escape").symlink_to(outside)
    scan = scan_repository_secrets(repo)
    assert not scan.complete
    assert any("outside the repository" in r for r in scan.incomplete_reasons)


def test_scan_covers_build_output_and_non_utf8_but_excludes_dependencies(tmp_path: Path):
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "config.js").write_text(f'module.exports = {{ dbPass: "{FAKE_TS_PASS}" }};\n')
    (tmp_path / "legacy.ini").write_bytes(b"caf\xe9=1\nPASSWORD=" + FAKE_NET_PASS.encode() + b"\n")
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "index.js").write_text('const token = "VendorFake-123";\n')

    scan = scan_repository_secrets(tmp_path)

    assert scan.complete
    assert {FAKE_TS_PASS, FAKE_NET_PASS} <= scan.values
    assert "VendorFake-123" not in scan.values


def _failing_repo(tmp_path: Path, test_body: str, extra_files: dict[str, str | bytes] | None = None) -> Path:
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "client.py").write_text("def total(a: int) -> int:\n    return a\n", encoding="utf-8")
    (repo / "tests" / "test_total.py").write_text(
        "import os\nfrom client import total\n\ndef test_total():\n" + test_body, encoding="utf-8"
    )
    for rel, content in (extra_files or {}).items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    return repo


def _run(repo: Path, test_cmd: str | None = None) -> tuple[list[str], object]:
    prompts: list[str] = []

    def generator(prompt: str) -> PatchBatch:
        prompts.append(prompt)
        return PatchBatch(edits=[])

    target = _target("def total(a: int) -> int:\n    return a\n")
    target = target.model_copy(update={"symbol_name": "total", "end_line": 2})
    kwargs = {"test_cmd": test_cmd} if test_cmd else {}
    result = verify_in_sandbox(
        repo_path=repo,
        edits=[PatchEdit(file_path="client.py", search_block="    return a", replace_block="    return a  # v2")],
        client=generator,
        changes=[_change()],
        targets=[target],
        max_retries=1,
        sandbox_mode="local",
        **kwargs,
    )
    return prompts, result


def test_retry_fails_closed_when_a_file_exceeds_the_scan_size_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # The test prints a value that no detector could recognise without the (unscanned) big file.
    unnamed_secret = "Opaque-" + "Fake-9z9z9z"
    repo = _failing_repo(
        tmp_path,
        f"    print({unnamed_secret!r})\n    assert total(1) == 2\n",
        {"data/fixture.json": '{"pad": "' + "a" * 400 + '"}'},
    )
    monkeypatch.setattr(redaction, "_SCAN_MAX_FILE_BYTES", 200)

    prompts, result = _run(repo)

    assert prompts == []  # nothing was sent to the provider for the retry
    assert "AI retry skipped: repository secret scan incomplete" in result.verification_output
    assert "larger than 200 bytes" in result.verification_output
    assert not result.verification_passed


def test_retry_fails_closed_when_scan_file_count_limit_is_reached(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    repo = _failing_repo(tmp_path, "    assert total(1) == 2\n")
    real_scan = verifier.scan_repository_secrets
    monkeypatch.setattr(
        verifier, "scan_repository_secrets", lambda root, max_files: real_scan(root, max_files=1)
    )

    prompts, result = _run(repo)

    assert prompts == []
    assert "file limit of 1 reached" in result.verification_output


def test_first_attempt_is_unaffected_by_scan_limits(wire: WireCapture, monkeypatch: pytest.MonkeyPatch):
    """The first attempt never depends on the repository scan; the content redactor protects it."""
    monkeypatch.setattr(redaction, "_SCAN_MAX_FILE_BYTES", 1)
    monkeypatch.setattr(
        verifier, "scan_repository_secrets", lambda *a, **k: pytest.fail("first attempt must not scan")
    )
    generate_patches([_change()], [_target(RAW_PROMPT)], creds=_creds("groq"))
    assert len(wire.requests) == 1
    _assert_clean(wire.requests[0][1])


# ------------------------------------------------- 2. environment-provided secrets


def test_host_environment_secrets_never_reach_tests_or_the_prompt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Host variables are not forwarded to the sandbox, so a test cannot print them."""
    monkeypatch.setenv("DATABASE_PASSWORD", FAKE_ENV_PASS)
    monkeypatch.setenv("GROQ_API_KEY", "gsk_" + "FakeHostKey" * 3)
    repo = _failing_repo(
        tmp_path,
        "    print('DBPW=' + str(os.environ.get('DATABASE_PASSWORD')))\n"
        "    print('GROQ=' + str(os.environ.get('GROQ_API_KEY')))\n"
        "    assert total(1) == 2\n",
    )

    prompts, _ = _run(repo)

    assert prompts
    assert "DBPW=None" in prompts[-1] and "GROQ=None" in prompts[-1]
    assert all(FAKE_ENV_PASS not in p and "FakeHostKey" not in p for p in prompts)


def test_env_secret_set_by_repository_conftest_is_scrubbed_from_output(tmp_path: Path):
    repo = _failing_repo(
        tmp_path,
        "    print(os.environ['DATABASE_PASSWORD'])\n    assert total(1) == 2\n",
        {"tests/conftest.py": f'import os\nos.environ["DATABASE_PASSWORD"] = "{FAKE_ENV_PASS}"\n'},
    )

    prompts, _ = _run(repo)

    assert prompts and "test_total" in prompts[-1]
    assert all(FAKE_ENV_PASS not in p for p in prompts)


def test_env_secret_in_operator_test_command_is_scrubbed_from_output(tmp_path: Path):
    repo = _failing_repo(tmp_path, "    print(os.environ['DATABASE_PASSWORD'])\n    assert total(1) == 2\n")

    prompts, _ = _run(repo, test_cmd=f"DATABASE_PASSWORD={FAKE_ENV_PASS} {sys.executable} -m pytest -q")

    assert prompts and "test_total" in prompts[-1]
    assert all(FAKE_ENV_PASS not in p for p in prompts)


def test_env_secret_in_patchpr_profile_or_package_script_is_learned(tmp_path: Path):
    (tmp_path / ".patchpr.yaml").write_text(
        f'verify:\n  - path: .\n    command: "DATABASE_PASSWORD={FAKE_ENV_PASS} pytest -q"\n', encoding="utf-8"
    )
    (tmp_path / "package.json").write_text(
        '{"scripts": {"test": "API_TOKEN=' + FAKE_DB_PASS + ' jest"}}', encoding="utf-8"
    )
    scan = scan_repository_secrets(tmp_path)
    assert {FAKE_ENV_PASS, FAKE_DB_PASS} <= scan.values


def test_ordinary_environment_assignments_are_not_redacted():
    for text in ("NODE_ENV=production npm test", "CI=true pytest", 'os.environ["HOME"] = "/tmp"', "PYTHONPATH=. pytest -q"):
        assert redaction.redact_text(text)[0] == text


def test_redaction_is_idempotent():
    once = redaction.redact_for_llm(RAW_PROMPT)
    twice, found = redaction.redact_text(once)
    assert once == twice and not found
    assert os.environ.get("PYTHON_DOTENV_DISABLED")  # suite isolation still in force


@pytest.mark.parametrize(
    "header",
    ["class Settings:", "try:", "if DEBUG:", "else:", "TARGET SNIPPETS TO UPDATE:"],
)
def test_assignment_after_a_colon_terminated_line_is_redacted(header: str):
    """On 75ab8f4 a line ending in `word:` let the next secret assignment through: the regex
    read `word` as the name and the secret's name as its type annotation, then skipped it."""
    for line in (f'    DB_PASS = "{FAKE_DB_PASS}"', f'    password: "{FAKE_DB_PASS}"', f"    api_key = '{FAKE_DB_PASS}'"):
        redacted, _ = redaction.redact_text(f"{header}\n{line}\n")
        assert FAKE_DB_PASS not in redacted, (header, line)
        assert header in redacted


def test_redacted_quoted_values_keep_their_quotes():
    assert redaction.redact_for_llm('password = "' + FAKE_DB_PASS + '"') == 'password = "[REDACTED]"'
