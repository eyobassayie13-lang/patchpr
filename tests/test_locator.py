"""Tests for the tree-sitter multi-language AST locator."""

from pathlib import Path
import pytest

from patchpr.locator import locate_affected_targets
from patchpr.models import BreakingChange, ChangeType, CodeTarget


def test_locate_python_repo_pass1_and_pass2(tmp_path: Path):
    """
    Python repo test:
    - client.py calls f"{base}/v1/sync"
    - service.py imports and calls that wrapper function
    - tests/test_client.py tests it
    Verify Pass 1 finds client.py and Pass 2 finds service.py + tests/test_client.py.
    """
    client_py = tmp_path / "client.py"
    client_py.write_text(
        "import httpx\n"
        "\n"
        "def sync_batch(base: str):\n"
        '    return httpx.get(f"{base}/v1/sync")\n'
    )

    service_py = tmp_path / "service.py"
    service_py.write_text(
        "from client import sync_batch\n"
        "\n"
        "def run_service():\n"
        '    return sync_batch("https://api.example.com")\n'
    )

    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    test_client_py = tests_dir / "test_client.py"
    test_client_py.write_text(
        "from client import sync_batch\n"
        "\n"
        "def test_sync():\n"
        '    res = sync_batch("http://localhost")\n'
        "    assert res is not None\n"
    )

    change = BreakingChange(
        change_type=ChangeType.ENDPOINT_REMOVED,
        method="GET",
        path="/v1/sync",
        summary="Endpoint GET /v1/sync was removed",
    )

    targets = locate_affected_targets(tmp_path, [change])

    assert len(targets) == 3

    # Pass 1: client.py direct call site
    client_target = next(t for t in targets if t.file_path == "client.py")
    assert client_target.language == "python"
    assert client_target.symbol_name == "sync_batch"
    assert client_target.is_caller_reference is False
    assert client_target.imports_header == "import httpx"
    assert 'return httpx.get(f"{base}/v1/sync")' in client_target.snippet
    assert client_target.matched_changes == [change]
    assert client_target.start_line == 3
    assert client_target.end_line == 4

    # Pass 2: service.py caller
    service_target = next(t for t in targets if t.file_path == "service.py")
    assert service_target.language == "python"
    assert service_target.symbol_name == "run_service"
    assert service_target.is_caller_reference is True
    assert service_target.imports_header == "from client import sync_batch"
    assert 'sync_batch("https://api.example.com")' in service_target.snippet
    assert service_target.matched_changes == [change]

    # Pass 2: tests/test_client.py test caller
    test_target = next(t for t in targets if t.file_path == "tests/test_client.py")
    assert test_target.language == "python"
    assert test_target.symbol_name == "test_sync"
    assert test_target.is_caller_reference is True
    assert test_target.imports_header == "from client import sync_batch"
    assert 'res = sync_batch("http://localhost")' in test_target.snippet
    assert test_target.matched_changes == [change]


def test_locate_typescript_repo(tmp_path: Path):
    """
    TypeScript repo test:
    - types.ts defines an interface with the old fields
    - api.ts uses template literal `${BASE}/v1/sync/${id}`
    - api.test.ts calls it
    Verify all affected targets are found cleanly.
    """
    types_ts = tmp_path / "types.ts"
    types_ts.write_text(
        "export interface SyncPayload {\n"
        "  old_field: string;\n"
        "  count: number;\n"
        "}\n"
    )

    api_ts = tmp_path / "api.ts"
    api_ts.write_text(
        'import { SyncPayload } from "./types";\n'
        "\n"
        "export async function syncBatch(id: string, payload: SyncPayload) {\n"
        '  const BASE = "https://api.example.com";\n'
        "  return fetch(`${BASE}/v1/sync/${id}`);\n"
        "}\n"
    )

    api_test_ts = tmp_path / "api.test.ts"
    api_test_ts.write_text(
        'import { syncBatch } from "./api";\n'
        "\n"
        'test("syncBatch integration test", async () => {\n'
        '  await syncBatch("123", { old_field: "test", count: 1 });\n'
        "});\n"
    )

    change = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_REMOVED,
        method="POST",
        path="/v1/sync/{id}",
        field_path="old_field",
        summary="Request field 'old_field' was removed",
    )

    targets = locate_affected_targets(tmp_path, [change])

    assert len(targets) == 3

    # Pass 1: types.ts model target
    types_target = next(t for t in targets if t.file_path == "types.ts")
    assert types_target.language == "typescript"
    assert types_target.symbol_name == "SyncPayload"
    assert types_target.is_caller_reference is False
    assert "old_field: string;" in types_target.snippet
    assert types_target.matched_changes == [change]

    # Pass 1: api.ts direct endpoint call site
    api_target = next(t for t in targets if t.file_path == "api.ts")
    assert api_target.language == "typescript"
    assert api_target.symbol_name == "syncBatch"
    assert api_target.is_caller_reference is False
    assert types_target.file_path == "types.ts"
    assert "syncBatch" in api_target.snippet
    assert api_target.matched_changes == [change]

    # Pass 2: api.test.ts caller reference
    test_target = next(t for t in targets if t.file_path == "api.test.ts")
    assert test_target.language == "typescript"
    assert test_target.is_caller_reference is True
    assert "syncBatch" in test_target.snippet
    assert test_target.matched_changes == [change]


def test_comment_immunity(tmp_path: Path):
    """
    Comment immunity test:
    A comment # /v1/sync or // /v1/sync in an unrelated file must NOT produce a CodeTarget.
    """
    notes_py = tmp_path / "notes.py"
    notes_py.write_text(
        "# /v1/sync is deprecated\n"
        "# TODO: migration away from /v1/sync\n"
        '"""Module docstring mentioning /v1/sync."""\n'
        "\n"
        "def unrelated_calc(x: int) -> int:\n"
        "    # /v1/sync should never match here\n"
        '    """Docstring for calc referencing /v1/sync."""\n'
        "    return x * 2\n"
    )

    notes_ts = tmp_path / "notes.ts"
    notes_ts.write_text(
        "// /v1/sync note\n"
        "/*\n"
        "  Multi-line comment mentioning /v1/sync\n"
        "*/\n"
        "export function unrelatedTs(y: number): number {\n"
        "  // /v1/sync comment\n"
        "  return y * 2;\n"
        "}\n"
    )

    change = BreakingChange(
        change_type=ChangeType.ENDPOINT_REMOVED,
        method="GET",
        path="/v1/sync",
        summary="GET /v1/sync removed",
    )

    targets = locate_affected_targets(tmp_path, [change])
    assert len(targets) == 0


def test_deduplication_and_merging(tmp_path: Path):
    """
    Multiple endpoint calls or matches in the same enclosing block must produce a single
    CodeTarget with deduplicated and merged matched_changes.
    """
    client_py = tmp_path / "client.py"
    client_py.write_text(
        "import httpx\n"
        "\n"
        "def execute_sync(base: str):\n"
        '    r1 = httpx.get(f"{base}/v1/sync")\n'
        '    r2 = httpx.post(f"{base}/v1/sync")\n'
        "    return r1, r2\n"
    )

    ch1 = BreakingChange(
        change_type=ChangeType.ENDPOINT_METHOD_CHANGED,
        method="GET",
        path="/v1/sync",
        summary="GET changed to POST",
    )
    ch2 = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_REMOVED,
        method="POST",
        path="/v1/sync",
        field_path="payload",
        summary="payload removed",
    )

    targets = locate_affected_targets(tmp_path, [ch1, ch2])
    assert len(targets) == 1
    assert targets[0].symbol_name == "execute_sync"
    assert targets[0].file_path == "client.py"
    assert len(targets[0].matched_changes) == 2
    assert set(targets[0].matched_changes) == {ch1, ch2}


def test_parameterized_paths(tmp_path: Path):
    """
    Test parameterized path matching across f-strings and JS template strings.
    """
    py_file = tmp_path / "client.py"
    py_file.write_text(
        "import requests\n"
        "\n"
        "def get_user(uid: str):\n"
        '    return requests.get(f"/users/{uid}")\n'
    )

    ts_file = tmp_path / "client.ts"
    ts_file.write_text(
        "export function fetchUser(userId: string) {\n"
        "  return fetch(`/users/${userId}`);\n"
        "}\n"
    )

    change = BreakingChange(
        change_type=ChangeType.ENDPOINT_REMOVED,
        method="GET",
        path="/users/{id}",
        summary="GET /users/{id} removed",
    )

    targets = locate_affected_targets(tmp_path, [change])
    assert len(targets) == 2
    paths = {t.file_path for t in targets}
    assert paths == {"client.py", "client.ts"}


def test_ignored_directories(tmp_path: Path):
    """
    Verify ignored directories (.git, node_modules, venv, .venv, __pycache__, dist, build)
    are skipped even if they contain matching endpoints.
    """
    for ignored in [".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"]:
        folder = tmp_path / ignored
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "file.py").write_text('def sync(): return "/v1/sync"')
        (folder / "file.ts").write_text('export const s = () => "/v1/sync";')

    change = BreakingChange(
        change_type=ChangeType.ENDPOINT_REMOVED,
        method="GET",
        path="/v1/sync",
        summary="removed",
    )

    targets = locate_affected_targets(tmp_path, [change])
    assert len(targets) == 0


def test_empty_changes(tmp_path: Path):
    """Empty breaking changes list must immediately return an empty list."""
    (tmp_path / "app.py").write_text('def test(): return "/v1/sync"')
    assert locate_affected_targets(tmp_path, []) == []


def test_python_models_base_model_and_typed_dict(tmp_path: Path):
    """
    Verify Python BaseModel and TypedDict data models referencing changed fields are detected.
    """
    models_py = tmp_path / "models.py"
    models_py.write_text(
        "from pydantic import BaseModel\n"
        "from typing import TypedDict\n"
        "\n"
        "class UserModel(BaseModel):\n"
        "    old_field: str\n"
        "    name: str\n"
        "\n"
        "class UserDict(TypedDict):\n"
        "    old_field: int\n"
        "\n"
        "class PlainClass:\n"
        "    old_field: str\n"
    )

    change = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_REMOVED,
        method="POST",
        path="/users",
        field_path="old_field",
        summary="old_field removed",
    )

    targets = locate_affected_targets(tmp_path, [change])
    symbols = {t.symbol_name for t in targets}
    assert "UserModel" in symbols
    assert "UserDict" in symbols


def test_typescript_type_alias_and_arrow_functions(tmp_path: Path):
    """
    Verify TypeScript type aliases and exported arrow functions are captured.
    """
    ts_file = tmp_path / "api.ts"
    ts_file.write_text(
        "export type RequestType = {\n"
        "  legacy_param: string;\n"
        "};\n"
        "\n"
        "export const sendRequest = async (payload: RequestType) => {\n"
        '  return fetch("/v1/send");\n'
        "};\n"
    )

    ch_field = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_RENAMED,
        method="POST",
        path="/v1/send",
        field_path="new_param",
        old_value="legacy_param",
        summary="param renamed",
    )
    ch_endpoint = BreakingChange(
        change_type=ChangeType.ENDPOINT_METHOD_CHANGED,
        method="GET",
        path="/v1/send",
        summary="method changed",
    )

    targets = locate_affected_targets(tmp_path, [ch_field, ch_endpoint])
    symbols = {t.symbol_name for t in targets}
    assert "RequestType" in symbols
    assert "sendRequest" in symbols


def test_locate_transitive_callers_and_tests(tmp_path: Path):
    """Verify Pass 2 transitive caller tracing locates test callers of wrapper functions."""
    client_py = tmp_path / "client.py"
    client_py.write_text(
        "import httpx\n"
        "def make_charge(payer: str):\n"
        '    return httpx.post("https://api.com/v1/charges", json={"payer": payer})\n'
    )

    checkout_py = tmp_path / "checkout.py"
    checkout_py.write_text(
        "from client import make_charge\n"
        "def process_order(email: str):\n"
        "    return make_charge(email)\n"
    )

    test_py = tmp_path / "test_checkout.py"
    test_py.write_text(
        "from checkout import process_order\n"
        "def test_process_order():\n"
        '    res = process_order("test@example.com")\n'
        "    assert res is not None\n"
    )

    change = BreakingChange(
        change_type=ChangeType.ENDPOINT_REMOVED,
        method="POST",
        path="/v1/charges",
        summary="Endpoint POST /v1/charges removed",
    )

    targets = locate_affected_targets(tmp_path, [change])
    found_files = {t.file_path for t in targets}
    assert "client.py" in found_files
    assert "checkout.py" in found_files
    assert "test_checkout.py" in found_files

    test_target = next(t for t in targets if t.file_path == "test_checkout.py")
    assert test_target.symbol_name == "test_process_order"
    assert test_target.is_caller_reference is True


def test_sibling_interface_and_class_discovery(tmp_path: Path):
    """Verify that when a schema/types file matches a type, referenced sibling interfaces/classes in that same file are included."""
    # 1. TypeScript types.ts with CompletionResponse referencing Choice
    ts_dir = tmp_path / "ts_repo"
    ts_dir.mkdir()
    (ts_dir / "types.ts").write_text(
        "export interface Choice {\n"
        "  text: string;\n"
        "  index: number;\n"
        "}\n\n"
        "export interface CompletionResponse {\n"
        "  id: string;\n"
        "  choices: Choice[];\n"
        "}\n",
        encoding="utf-8",
    )

    change = BreakingChange(
        change_type=ChangeType.RESPONSE_FIELD_RENAMED,
        method="POST",
        path="/v1/completions",
        field_path="choices",
        old_value="choices",
        new_value="results",
        summary="choices renamed to results",
    )

    ts_targets = locate_affected_targets(ts_dir, [change])
    ts_symbols = {t.symbol_name for t in ts_targets}
    assert "CompletionResponse" in ts_symbols
    assert "Choice" in ts_symbols  # Sibling interface included!

    choice_target = next(t for t in ts_targets if t.symbol_name == "Choice")
    assert choice_target.is_caller_reference is False
    assert choice_target.is_type_definition is True
    assert "text: string;" in choice_target.snippet

    # 2. Python models.py with CompletionResponse referencing Choice
    py_dir = tmp_path / "py_repo"
    py_dir.mkdir()
    (py_dir / "models.py").write_text(
        "from pydantic import BaseModel\n\n"
        "class Choice(BaseModel):\n"
        "    text: str\n"
        "    index: int\n\n"
        "class CompletionResponse(BaseModel):\n"
        "    id: str\n"
        "    choices: list[Choice]\n",
        encoding="utf-8",
    )

    py_targets = locate_affected_targets(py_dir, [change])
    py_symbols = {t.symbol_name for t in py_targets}
    assert "CompletionResponse" in py_symbols
    assert "Choice" in py_symbols  # Sibling class included!

    py_choice = next(t for t in py_targets if t.symbol_name == "Choice")
    assert py_choice.is_caller_reference is False
    assert py_choice.is_type_definition is True
    assert "text: str" in py_choice.snippet

