"""JSON specs with surrogate-pair escapes, uv/poetry lockfiles beside clean PEP 621 dependencies, and
locator noise from ambient `.d.ts` files and the generic `capture` method. No network or Docker."""

from pathlib import Path

import pytest

from patchpr.differ import load_spec, load_spec_with_sha256
from patchpr.integrations.github.clone import _install_controlled_dependencies
from patchpr.jobs.hosted_poller import _parse_spec
from patchpr.locator import locate_affected_targets
from patchpr.models import BreakingChange, ChangeType
from patchpr.sandbox.executor import DockerSandboxExecutor, ExecutionResult
from patchpr.sandbox.workspace import (
    inspect_dependency_support,
    validate_dependency_manifests,
)

# Raw JSON text exactly as twilio_api_v2010.json ships it: an emoji as a \uXXXX surrogate pair.
EMOJI_SPEC = '{"openapi": "3.0.1", "info": {"title": "t", "version": "1"}, "paths": {}, "x-example": "Hello! \\ud83d\\udc4d"}'


# --- 1. JSON before YAML -----------------------------------------------------------------------------
def test_json_spec_with_surrogate_pair_parses(tmp_path: Path):
    spec_file = tmp_path / "twilio_api_v2010.json"
    spec_file.write_text(EMOJI_SPEC, encoding="utf-8")
    for source in (EMOJI_SPEC, spec_file, str(spec_file)):
        assert load_spec(source)["x-example"] == "Hello! \U0001f44d"
    assert _parse_spec(EMOJI_SPEC)["x-example"] == "Hello! \U0001f44d"  # hosted poller path


def test_yaml_and_yaml_flow_mappings_still_parse():
    assert load_spec("openapi: 3.0.1\npaths: {}\n")["openapi"] == "3.0.1"
    assert load_spec("{openapi: 3.0.1, paths: {}}")["paths"] == {}  # starts with "{" but is YAML
    with pytest.raises(ValueError):
        load_spec_with_sha256("- just\n- a list\n")


# --- 2. uv.lock / poetry.lock beside PEP 621 dependencies --------------------------------------------
PEP621 = '[project]\nname = "x"\ndependencies = ["requests>=2.31", "pydantic~=2.10"]\n'


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        (tmp_path / rel).write_text(body, encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("lockfile", ["uv.lock", "poetry.lock"])
def test_lockfile_beside_clean_pep621_installs_the_validated_list_with_pip(tmp_path: Path, monkeypatch, lockfile):
    repo = _repo(tmp_path, {"pyproject.toml": PEP621, lockfile: "version = 1\n"})
    assert inspect_dependency_support(repo).supported is True
    assert validate_dependency_manifests(repo) is None
    seen: list[str] = []
    monkeypatch.setattr(DockerSandboxExecutor, "run_dependency_fetch",
                        lambda self, cmd, workspace_root, timeout=180: (seen.append(cmd), ExecutionResult(0, "ok"))[1])

    result = _install_controlled_dependencies(repo, sandbox_mode="docker")

    assert result.complete, result.summary
    [cmd] = seen
    assert "--only-binary=:all:" in cmd and "uv " not in cmd and "poetry" not in cmd
    assert (repo / ".patchpr_pydeps/patchpr-requirements.txt").read_text().split() == ["requests>=2.31", "pydantic~=2.10"]


@pytest.mark.parametrize(("lockfile", "pyproject"), [
    ("uv.lock", '[project]\nname = "x"\n'),  # pure uv: no PEP 621 dependencies
    ("uv.lock", '[project]\nname = "x"\ndependencies = []\n'),
    ("uv.lock", PEP621 + '[tool.uv.sources]\nrequests = { git = "https://github.com/psf/requests" }\n'),
    ("uv.lock", PEP621 + '[[tool.uv.index]]\nname = "corp"\nurl = "https://pypi.corp.example.com/simple"\n'),
    ("uv.lock", '[project]\nname = "x"\ndependencies = ["internal @ git+https://example.com/x.git"]\n'),
    ("poetry.lock", '[tool.poetry.dependencies]\npython = "^3.12"\nrequests = "^2.31"\n'),  # poetry-only
    ("poetry.lock", PEP621 + '[[tool.poetry.source]]\nname = "corp"\nurl = "https://pypi.corp.example.com/simple"\n'),
    ("uv.lock", "not = [valid toml"),
])
def test_lockfile_is_still_rejected_without_clean_pep621_dependencies(tmp_path: Path, lockfile, pyproject):
    repo = _repo(tmp_path, {"pyproject.toml": pyproject, lockfile: "version = 1\n"})
    result = inspect_dependency_support(repo)
    assert result.supported is False and result.detected_format == lockfile.split(".")[0]


def test_lockfile_without_pyproject_is_rejected(tmp_path: Path):
    repo = _repo(tmp_path, {"uv.lock": "version = 1\n", "requirements.txt": "requests\n"})
    assert inspect_dependency_support(repo).supported is False


# --- 3. locator noise --------------------------------------------------------------------------------
def test_ambient_declaration_files_are_ignored(tmp_path: Path):
    body = 'export async function createPr(): Promise<Response> {\n  return fetch("https://api.github.com/repos/o/r/pulls", { method: "POST" });\n}\n'
    for name in ("src/client.ts", "src/worker-configuration.d.ts", "types/env.d.mts", "types/env.d.cts"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(body, encoding="utf-8")
    change = BreakingChange(change_type=ChangeType.RESPONSE_FIELD_REMOVED, method="POST",
                            path="/repos/{owner}/{repo}/pulls", field_path="merge_commit_sha", summary="removed")
    assert {t.file_path for t in locate_affected_targets(tmp_path, [change])} == {"src/client.ts"}


def test_capture_is_a_generic_method_name(tmp_path: Path):
    (tmp_path / "intents.py").write_text(
        "import requests\n\nclass PaymentIntent:\n    def capture(self, intent):\n"
        '        return requests.post(f"https://api.stripe.com/v1/payment_intents/{intent}/capture")\n',
        encoding="utf-8",
    )
    (tmp_path / "charges.py").write_text(  # an unrelated `capture`: must not become a caller target
        "def settle(charge):\n    return charge.capture()\n", encoding="utf-8"
    )
    change = BreakingChange(change_type=ChangeType.REQUEST_FIELD_RENAMED, method="POST",
                            path="/v1/payment_intents/{intent}/capture", field_path="capture_amount", summary="renamed")
    files = {t.file_path for t in locate_affected_targets(tmp_path, [change])}
    assert files == {"intents.py"}
