"""Post-audit Phase 1 regression tests: secrets must never reach an LLM prompt (F8, N1 follow-up).

Every credential below is fake. Values are built by concatenation so that no complete
credential-shaped literal sits in the source tree.

The end-to-end tests use only APIs that also exist on 5c4c198 so they can be run against it.
"""

from pathlib import Path

import pytest

from patchpr.models import BreakingChange, ChangeType, CodeTarget, PatchBatch, PatchEdit
from patchpr.patcher import generate_patches
from patchpr.verifier import _extract_referenced_repo_files, verify_in_sandbox

FAKE_DB_PASS = "FakeDbPass-" + "0001x"
FAKE_URL_PASS = "FakeUrlPass-" + "0002x"
FAKE_STRIPE = "sk_" + "live_" + "FAKE0000fake1111FAKE2222"
FAKE_AKIA = "AKIA" + "FAKEFAKEFAKE0000"
FAKE_NET_PASS = "FakeNetPass-" + "0003x"
FAKE_TS_PASS = "FakeTsPass-" + "0004x"
FAKE_SECRETS = {
    "DB_PASS": FAKE_DB_PASS,
    "DATABASE_URL password": FAKE_URL_PASS,
    "sk_live key": FAKE_STRIPE,
    "AKIA key": FAKE_AKIA,
    "appsettings.json password": FAKE_NET_PASS,
    "dbPass": FAKE_TS_PASS,
}

CONFIG_PY = (
    "import os\n"
    f'DB_PASS = "{FAKE_DB_PASS}"\n'
    f'DATABASE_URL = "postgresql://app:{FAKE_URL_PASS}@db.internal:5432/app"\n'
    f'STRIPE_KEY = "{FAKE_STRIPE}"\n'
    f'AWS_ACCESS_KEY_ID = "{FAKE_AKIA}"\n'
    'API_BASE = "https://api.example.com/v1"\n'
)
APPSETTINGS_JSON = (
    '{\n  "ConnectionStrings": {\n'
    f'    "Default": "Server=db.internal;Database=app;User Id=sa;Password={FAKE_NET_PASS};"\n'
    '  },\n  "Logging": {"LogLevel": {"Default": "Information"}}\n}\n'
)
CONFIG_TS = (
    "export const config = {\n"
    '  dbHost: "db.internal",\n'
    f'  dbPass: "{FAKE_TS_PASS}",\n'
    "};\n"
)
CLIENT_PY = (
    "from app import config\n\n"
    "def charge(amount: int) -> dict:\n"
    '    return {"url": config.API_BASE + "/charges", "amount": amount}\n'
)


def _assert_no_fake_secrets(text: str) -> None:
    leaked = [label for label, value in FAKE_SECRETS.items() if value in text]
    assert not leaked, f"fake credentials leaked into LLM prompt: {leaked}"


def _make_repo(root: Path) -> Path:
    repo = root / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "config.py").write_text(CONFIG_PY, encoding="utf-8")
    (repo / "appsettings.json").write_text(APPSETTINGS_JSON, encoding="utf-8")
    (repo / "src" / "config.ts").write_text(CONFIG_TS, encoding="utf-8")
    (repo / "client.py").write_text(CLIENT_PY, encoding="utf-8")
    # The failing test both names every config file (so the retry context reads them) and makes
    # pytest print DB_PASS's value in its assertion diff, with no variable name next to it.
    (repo / "tests" / "test_client.py").write_text(
        "from app import config\n"
        "from client import charge\n\n"
        "def test_charge():\n"
        '    print("loaded app/config.py:2 appsettings.json:3 src/config.ts:3")\n'
        '    assert charge(5)["amount"] == 5\n'
        '    assert config.DB_PASS == "expected-password"\n',
        encoding="utf-8",
    )
    return repo


def _change() -> BreakingChange:
    return BreakingChange(
        change_type=ChangeType.RESPONSE_FIELD_RENAMED, method="POST", path="/charges", summary="x"
    )


def _client_target(change: BreakingChange) -> CodeTarget:
    return CodeTarget(
        file_path="client.py",
        language="python",
        symbol_name="charge",
        start_line=3,
        end_line=4,
        imports_header="from app import config",
        snippet='def charge(amount: int) -> dict:\n    return {"url": config.API_BASE + "/charges", "amount": amount}\n',
        matched_changes=[change],
    )


def test_retry_prompt_never_contains_fake_credentials(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    repo = _make_repo(tmp_path)
    change = _change()
    prompts: list[str] = []

    def generator(prompt: str) -> PatchBatch:
        prompts.append(prompt)
        return PatchBatch(
            edits=[
                PatchEdit(
                    file_path="client.py",
                    search_block='"amount": amount}',
                    replace_block='"amount": int(amount)}',
                    rationale="retry",
                )
            ]
        )

    verify_in_sandbox(
        repo_path=repo,
        edits=[
            PatchEdit(
                file_path="client.py",
                search_block='return {"url"',
                replace_block='return {"url"  # v2\n        ',
            )
        ],
        client=generator,
        changes=[change],
        targets=[_client_target(change)],
        max_retries=1,
        sandbox_mode="local",
    )

    assert prompts, "the failing test should have triggered a retry prompt"
    retry_prompt = prompts[-1]
    # The retry context really did pull in each config file (so the redaction is what protects it).
    for rel in ("app/config.py", "appsettings.json", "src/config.ts"):
        assert f"--- Content of '{rel}' ---" in retry_prompt
    for prompt in prompts:
        _assert_no_fake_secrets(prompt)
    # Useful, non-sensitive context survives.
    assert 'API_BASE = "https://api.example.com/v1"' in retry_prompt
    assert '"Default": "Information"' in retry_prompt
    assert 'dbHost: "db.internal"' in retry_prompt
    assert "Server=db.internal;Database=app;User Id=sa;Password=" in retry_prompt
    # Nothing printed while reporting the redaction (or anything else) contains a fake secret.
    out = capsys.readouterr()
    _assert_no_fake_secrets(out.out + out.err)


def test_first_attempt_prompt_redacts_secrets_in_target_snippets(capsys: pytest.CaptureFixture[str]):
    """Repository snippets in the initial prompt are redacted too, not only retry context."""
    change = _change()
    target = CodeTarget(
        file_path="app/config.py",
        language="python",
        symbol_name="API_BASE",
        start_line=1,
        end_line=6,
        imports_header="import os",
        snippet=CONFIG_PY,
        matched_changes=[change],
    )
    ts_target = CodeTarget(
        file_path="src/config.ts",
        language="typescript",
        symbol_name="config",
        start_line=1,
        end_line=4,
        imports_header="",
        snippet=CONFIG_TS,
        matched_changes=[change],
    )
    prompts: list[str] = []

    def generator(prompt: str) -> PatchBatch:
        prompts.append(prompt)
        return PatchBatch(edits=[])

    generate_patches(
        changes=[change],
        targets=[target, ts_target],
        client=generator,
        error_context=f"appsettings.json: {APPSETTINGS_JSON}",
    )

    assert len(prompts) == 2
    for prompt in prompts:
        _assert_no_fake_secrets(prompt)
    assert 'API_BASE = "https://api.example.com/v1"' in prompts[0]
    out = capsys.readouterr()
    _assert_no_fake_secrets(out.out + out.err)


@pytest.mark.parametrize(
    ("rel_path", "content", "secret"),
    [
        ("app/config.py", CONFIG_PY, FAKE_DB_PASS),
        ("app/config.py", CONFIG_PY, FAKE_URL_PASS),
        ("app/config.py", CONFIG_PY, FAKE_STRIPE),
        ("app/config.py", CONFIG_PY, FAKE_AKIA),
        ("appsettings.json", APPSETTINGS_JSON, FAKE_NET_PASS),
        ("src/config.ts", CONFIG_TS, FAKE_TS_PASS),
    ],
)
def test_referenced_config_files_are_redacted_by_content(tmp_path: Path, rel_path: str, content: str, secret: str):
    """Ordinary file names (and .json files) cannot bypass content-based redaction."""
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")

    found = _extract_referenced_repo_files(f"Error at {rel_path}:2", tmp_path)

    assert rel_path in found  # still useful context, just redacted
    assert secret not in found[rel_path]
    assert "[REDACTED]" in found[rel_path]


def test_normal_source_code_is_kept_in_retry_context(tmp_path: Path):
    source = (
        "class Client:\n"
        "    def __init__(self, api_key: str, base_url: str = \"https://api.example.com\") -> None:\n"
        "        self.api_key = api_key\n"
        "        self.base_url = base_url\n\n"
        "    def headers(self) -> dict:\n"
        '        return {"Authorization": f"Bearer {self.api_key}"}\n\n'
        "    def charge(self, amount_cents: int, token: str) -> dict:\n"
        '        if amount_cents <= 0:\n'
        '            raise ValueError("amount must be positive")\n'
        '        return {"amount": amount_cents, "source": token, "passenger_count": "3"}\n'
    )
    (tmp_path / "client.py").write_text(source, encoding="utf-8")

    found = _extract_referenced_repo_files('File "client.py", line 10, in charge', tmp_path)

    assert "client.py" in found
    assert "[REDACTED]" not in found["client.py"]
    for line in source.splitlines():
        if line.strip():
            assert line in found["client.py"]


def test_redactor_detects_required_credential_kinds():
    from patchpr.redaction import is_secret_name, redact_text

    ghp = "ghp_" + "F" * 36
    jwt = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiJmYWtlLXVzZXIifQ" + ".ZmFrZS1zaWduYXR1cmU"
    samples = {
        f'GITHUB_PAT = "{ghp}"': ghp,
        f"session = '{jwt}'": jwt,
        'PASSWORD = "FakePasswordValue1"': "FakePasswordValue1",
        "client_secret: 'FakeClientSecret1'": "FakeClientSecret1",
        'API_KEY="FakeApiKeyValue1"': "FakeApiKeyValue1",
        "AUTH_TOKEN=FakeTokenValue1": "FakeTokenValue1",
        'db_password = os.getenv("DB_PASSWORD", "FakeDefaultPw1")': "FakeDefaultPw1",
        "redis://:FakeRedisPw1@cache:6379/0": "FakeRedisPw1",
        "password: FakeYamlPw1": "FakeYamlPw1",
    }
    for text, secret in samples.items():
        redacted, kinds = redact_text(text)
        assert secret not in redacted, text
        assert kinds, text
        assert all(secret not in kind for kind in kinds)

    assert is_secret_name("DB_PASS") and is_secret_name("dbPass") and is_secret_name("apiKey")
    for benign in ("passenger_count", "bypass", "compass", "tokenizer", "max_tokens", "base_url"):
        assert not is_secret_name(benign), benign


def test_redactor_leaves_code_references_alone():
    from patchpr.redaction import redact_text

    for code in (
        "self.api_key = api_key",
        "conn = connect(password=pw, host=host)",
        "conn = connect(password=self.password)",
        "token: str",
        "api_key: Optional[str] = None",
        "if password == expected:",
        "const handler = (token) => token.trim();",
        'headers = {"Authorization": f"Bearer {self.api_key}"}',
    ):
        assert redact_text(code)[0] == code, code


def test_secret_echoed_by_test_output_is_scrubbed_even_from_unreferenced_env_file(tmp_path: Path):
    """A value that lives only in .env (never sent itself) but is printed by a failing test is
    still scrubbed, because the checkout is scanned locally for literal secrets before a retry."""
    env_only_secret = "EnvOnly-" + "FakeSecret-9x"
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / ".env").write_text(f"PAYMENT_TOKEN={env_only_secret}\n", encoding="utf-8")
    (repo / "client.py").write_text("def total(a: int) -> int:\n    return a\n", encoding="utf-8")
    (repo / "tests" / "test_total.py").write_text(
        "from client import total\n\n"
        "def test_total():\n"
        f"    observed = {env_only_secret!r}\n"
        "    assert total(1) == 2, observed\n",
        encoding="utf-8",
    )
    change = _change()
    target = CodeTarget(
        file_path="client.py", language="python", symbol_name="total", start_line=1, end_line=2,
        imports_header="", snippet="def total(a: int) -> int:\n    return a\n", matched_changes=[change],
    )
    prompts: list[str] = []

    def generator(prompt: str) -> PatchBatch:
        prompts.append(prompt)
        return PatchBatch(edits=[])

    verify_in_sandbox(
        repo_path=repo,
        edits=[PatchEdit(file_path="client.py", search_block="    return a", replace_block="    return a  # v2")],
        client=generator, changes=[change], targets=[target], max_retries=1, sandbox_mode="local",
    )

    assert prompts
    assert "test_total" in prompts[-1]  # the failure itself is still reported
    assert all(env_only_secret not in p for p in prompts)


def test_weak_secret_values_do_not_clobber_unrelated_code():
    from patchpr.redaction import redact_text

    text = 'TOKEN_TYPE = "Bearer"\nheaders = {"Authorization": f"Bearer {self.api_key}"}\n'
    redacted, _ = redact_text(text)
    assert 'f"Bearer {self.api_key}"' in redacted
