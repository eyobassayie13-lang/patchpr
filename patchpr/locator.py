"""Tree-sitter multi-language AST locator for breaking API change call sites and data models."""

from collections import defaultdict
from collections.abc import Iterable
import os
from pathlib import Path
import re
from typing import Any, Literal, Optional

from tree_sitter import Language, Parser
import tree_sitter_python as tspy
import tree_sitter_typescript as tsts

from patchpr.models import BreakingChange, ChangeType, CodeTarget

_PY_LANGUAGE = Language(tspy.language())
_TS_LANGUAGE = Language(tsts.language_typescript())
_TSX_LANGUAGE = Language(tsts.language_tsx())

_PY_PARSER = Parser(_PY_LANGUAGE)
_TS_PARSER = Parser(_TS_LANGUAGE)
_TSX_PARSER = Parser(_TSX_LANGUAGE)

# Dependency/vendor/build output, never client code. Hidden directories (`.git`, `.venv`,
# `.patchpr_pydeps`, `.tox`, ...) are skipped as well.
IGNORED_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".patchpr_pydeps", "site-packages"}
Lang = Literal["python", "typescript", "javascript"]
# JavaScript (incl. JSX, ESM, CommonJS) is parsed with the TSX grammar, a syntactic superset of
# JavaScript + JSX that uses the same node types (call_expression, member_expression, string,
# template_string, ...), so all TypeScript analysis below applies unchanged.
SUPPORTED_EXTS: dict[str, tuple[Lang, str]] = {
    ".py": ("python", "py"),
    ".ts": ("typescript", "ts"),
    ".mts": ("typescript", "ts"),
    ".cts": ("typescript", "ts"),
    ".tsx": ("typescript", "tsx"),
    ".js": ("javascript", "tsx"),
    ".jsx": ("javascript", "tsx"),
    ".mjs": ("javascript", "tsx"),
    ".cjs": ("javascript", "tsx"),
}

# Python base classes / decorators that mark a class as a data model (not just any class).
_PY_MODEL_BASES = ("BaseModel", "TypedDict", "NamedTuple", "Schema", "Struct", "RootModel")
_PY_MODEL_DECORATORS = ("dataclass", "attr.s", "attrs.define", "attr.define", "define", "frozen")


def _walk_tree(node: Any):
    """Depth-first pre-order tree traversal."""
    stack = [node]
    while stack:
        curr = stack.pop()
        yield curr
        stack.extend(reversed(curr.children))


def _is_test_file(file_path: str) -> bool:
    """Returns True if the file path indicates a test file."""
    p = Path(file_path)
    stem = p.stem.lower()
    name = p.name.lower()
    posix_path = file_path.replace("\\", "/").lower()
    return (
        stem.startswith("test_")
        or stem.endswith("_test")
        or ".test." in name
        or ".spec." in name
        or "/tests/" in posix_path
        or "/test/" in posix_path
        or posix_path.startswith("tests/")
        or posix_path.startswith("test/")
    )


def _build_path_pattern(openapi_path: str) -> re.Pattern:
    """Build a regex pattern to match parameterized OpenAPI paths in source strings."""
    parts = re.split(r"\{[^{}]+\}", openapi_path.strip())
    # Placeholder matches f-string {uid}, JS template ${userId}, or concrete path segments
    placeholder = r'(?:\{[^{}]*\}|\$\{[^{}]*\}|[^/"\'`\s?#]+)'
    escaped = [re.escape(p) for p in parts]
    pattern = placeholder.join(escaped)
    # The path must end at a segment boundary (optional trailing slash, then the end of the string,
    # a query/fragment or a closing quote): `/messages` never matches `/messages/{id}/reactions`.
    boundary_end = r'/?(?=["\'`\s?#)}]|$)'
    full_pattern = rf"(?:^|[^a-zA-Z0-9_-]|://[^/\s\"'`]+){pattern}{boundary_end}"
    return re.compile(full_pattern)


_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_VERSION_SEGMENT = r"v\d+(?:\.\d+)?"
# A string literal that is, or ends with, an API version segment: "v1", "https://api.x.com/v1/".
_VERSION_LITERAL_RE = re.compile(rf"""["'`](?:[^"'`\s]*/)?({_VERSION_SEGMENT})/?["'`]""")


def _versioned_suffix(openapi_path: str) -> tuple[str, str] | None:
    """`/v1/Tollfree/Verifications` -> ("v1", "/Tollfree/Verifications") for SDKs that keep the version
    in the base URL.

    Only remainders with two or more literal (non-parameter) segments qualify, so neither `/v1/messages`
    nor `/v1/Services/{Sid}` falls back to a path every product of a multi-product SDK shares.
    """
    m = re.fullmatch(rf"/({_VERSION_SEGMENT})(/.+)", openapi_path.strip())
    literal = [s for s in m.group(2).split("/") if s and not s.startswith("{")] if m else []
    return (m.group(1), m.group(2)) if len(literal) >= 2 else None


def _file_api_versions(rel_path: str, source_bytes: bytes) -> set[str]:
    """Version segments a file is scoped to: its directories (`rest/messaging/v1/...`) or a base
    URL / version string literal it sets (`"https://api.x.com/v1"`, `Version(domain, "v1")`)."""
    found = {p for p in Path(rel_path).parts[:-1] if re.fullmatch(_VERSION_SEGMENT, p)}
    return found | set(_VERSION_LITERAL_RE.findall(source_bytes.decode("utf-8", errors="replace")))


def _visible_http_method(node: Any, source_bytes: bytes, lang: str) -> str | None:
    """HTTP method visible at the call a URL string is passed to, else None: `requests.post(url)`,
    `self._delete(url)`, `Route("POST", url)`, `request(url, method="PUT")`, `fetch(url, {method: "GET"})`."""
    args = node.parent
    if args is None or args.type not in ("argument_list", "arguments") or args.parent is None:
        return None
    called, _ = _call_target(args.parent, source_bytes, lang)
    if called and called.lstrip("_").lower() in _HTTP_METHODS:
        return called.lstrip("_").upper()
    for arg in args.named_children:
        value: Any = arg
        if arg.type == "keyword_argument":
            name = arg.child_by_field_name("name")
            value = arg.child_by_field_name("value") if name is not None and _node_text(name, source_bytes) == "method" else None
        elif arg.type in ("object", "dictionary"):
            pair = next(
                (
                    p for p in arg.named_children
                    if p.type == "pair" and p.child_by_field_name("key") is not None
                    and _node_text(p.child_by_field_name("key"), source_bytes).strip("\"'") == "method"
                ),
                None,
            )
            value = pair.child_by_field_name("value") if pair is not None else None
        text = _fold_string(value, source_bytes, {}) if value is not None and value.type == "string" else None
        if text and text.lower() in _HTTP_METHODS:
            return text.upper()
    return None


# Method names so common that a call by name alone says nothing about which API wrapper it hits:
# `.create()` on any object in a 2,800-file SDK is not a caller of *our* `create`. Dunders
# (`super().__init__()`) are treated the same way.
GENERIC_METHOD_NAMES = frozenset({
    "create", "get", "list", "post", "put", "patch", "delete", "update", "retrieve", "send",
    "request", "run", "call", "capture",
})


def _is_executable_py(node: Any) -> bool:
    """Check if Python string node is inside an executable expression (ignoring docstrings)."""
    curr = node.parent
    while curr:
        if curr.type in (
            "call",
            "assignment",
            "augmented_assignment",
            "return_statement",
            "yield",
            "for_statement",
            "with_statement",
            "binary_operator",
            "comparison_operator",
            "dictionary",
            "list",
            "set",
            "tuple",
            "keyword_argument",
        ):
            return True
        if curr.type in ("function_definition", "class_definition", "module"):
            break
        curr = curr.parent
    return False


def _is_executable_ts(node: Any) -> bool:
    """Check if TypeScript string or template string is inside an executable AST node."""
    curr = node.parent
    while curr:
        if curr.type in (
            "call_expression",
            "variable_declarator",
            "assignment_expression",
            "return_statement",
            "public_field_definition",
            "property_definition",
            "yield_expression",
            "binary_expression",
            "arguments",
            "array",
            "object",
            "pair",
        ):
            return True
        if curr.type in ("function_declaration", "class_declaration", "program"):
            break
        curr = curr.parent
    return False


def _get_enclosing_definition(node: Any, lang: str, source_bytes: bytes) -> tuple[Any, Optional[str]]:
    """Walk up parent chain to find enclosing function, method, class, or interface."""
    curr = node
    top_stmt = None
    enclosing = None
    symbol_name: Optional[str] = None

    while curr:
        if curr.parent and curr.parent.type in ("module", "program"):
            top_stmt = curr

        if lang == "python":
            if curr.type in ("function_definition", "class_definition"):
                enclosing = curr
                name_node = curr.child_by_field_name("name")
                if name_node:
                    symbol_name = name_node.text.decode("utf-8", errors="replace")
                if curr.parent and curr.parent.type == "decorated_definition":
                    enclosing = curr.parent
                break
        else:  # typescript
            if curr.type in (
                "function_declaration",
                "class_declaration",
                "interface_declaration",
                "type_alias_declaration",
                "method_definition",
            ):
                enclosing = curr
                name_node = curr.child_by_field_name("name")
                if name_node:
                    symbol_name = name_node.text.decode("utf-8", errors="replace")
                if curr.parent and curr.parent.type == "export_statement":
                    enclosing = curr.parent
                break
            elif curr.type in ("arrow_function", "function_expression"):
                if curr.parent and curr.parent.type == "variable_declarator":
                    name_node = curr.parent.child_by_field_name("name")
                    if name_node:
                        symbol_name = name_node.text.decode("utf-8", errors="replace")
                    decl = curr.parent.parent
                    enclosing = decl
                    if decl and decl.parent and decl.parent.type == "export_statement":
                        enclosing = decl.parent
                    break
                elif (
                    curr.parent
                    and curr.parent.type == "arguments"
                    and curr.parent.parent
                    and curr.parent.parent.type == "call_expression"
                ):
                    call_expr = curr.parent.parent
                    fn = call_expr.child_by_field_name("function")
                    fn_name = fn.text.decode("utf-8", errors="replace") if fn else ""
                    if fn_name in ("it", "test", "describe"):
                        test_name = None
                        for arg in curr.parent.children:
                            if arg.type == "string":
                                test_name = source_bytes[arg.start_byte:arg.end_byte].decode("utf-8", errors="replace").strip("\"'`")
                                break
                        symbol_name = test_name or fn_name
                        enclosing = (
                            call_expr.parent
                            if call_expr.parent and call_expr.parent.type == "expression_statement"
                            else call_expr
                        )
                        break

        curr = curr.parent

    if enclosing is None:
        enclosing = top_stmt or node
    return enclosing, symbol_name


def _get_called_symbol_py(node: Any) -> Optional[str]:
    """Extract invoked function or method symbol name in Python call node."""
    fn = node.child_by_field_name("function")
    if not fn:
        return None
    if fn.type == "identifier":
        return fn.text.decode("utf-8", errors="replace")
    if fn.type == "attribute":
        attr = fn.child_by_field_name("attribute")
        if attr:
            return attr.text.decode("utf-8", errors="replace")
    return None


def _get_called_symbol_ts(node: Any) -> Optional[str]:
    """Extract invoked function or method symbol name in TypeScript call_expression node."""
    fn = node.child_by_field_name("function")
    if not fn:
        return None
    if fn.type == "identifier":
        return fn.text.decode("utf-8", errors="replace")
    if fn.type == "member_expression":
        prop = fn.child_by_field_name("property")
        if prop:
            return prop.text.decode("utf-8", errors="replace")
    return None


def _extract_imports_header(root_node: Any, source_bytes: bytes, lang: str) -> str:
    """Extract top-level import statements from root AST node."""
    imports: list[str] = []
    if lang == "python":
        for child in root_node.children:
            if child.type in ("import_statement", "import_from_statement"):
                imports.append(source_bytes[child.start_byte:child.end_byte].decode("utf-8", errors="replace"))
    else:
        for child in root_node.children:
            if child.type == "import_statement":
                imports.append(source_bytes[child.start_byte:child.end_byte].decode("utf-8", errors="replace"))
    return "\n".join(imports)


def _extract_py_class_fields(class_node: Any) -> list[str]:
    """Extract attribute names defined in a Python class body."""
    body = class_node.child_by_field_name("body")
    if not body:
        return []
    fields: list[str] = []
    for stmt in body.children:
        assign_node = None
        if stmt.type == "expression_statement":
            for c in stmt.children:
                if c.type in ("assignment", "augmented_assignment"):
                    assign_node = c
                    break
        elif stmt.type in ("assignment", "augmented_assignment"):
            assign_node = stmt

        if assign_node:
            left = assign_node.child_by_field_name("left")
            if left and left.type == "identifier":
                fields.append(left.text.decode("utf-8", errors="replace"))
    return fields


def _extract_ts_model_fields(node: Any) -> list[str]:
    """Extract property names defined in a TypeScript interface or type alias."""
    fields: list[str] = []
    if node.type == "interface_declaration":
        body = node.child_by_field_name("body")
        if body:
            for prop in body.children:
                if prop.type == "property_signature":
                    name = prop.child_by_field_name("name")
                    if name:
                        fields.append(name.text.decode("utf-8", errors="replace"))
    elif node.type == "type_alias_declaration":
        val = node.child_by_field_name("value")
        if val and val.type == "object_type":
            for prop in val.children:
                if prop.type == "property_signature":
                    name = prop.child_by_field_name("name")
                    if name:
                        fields.append(name.text.decode("utf-8", errors="replace"))
    return fields


def _node_text(node: Any, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _is_module_level(stmt: Any) -> bool:
    parent = stmt.parent
    if parent is not None and parent.type == "export_statement":
        parent = parent.parent
    return parent is not None and parent.type in ("module", "program")


def _iter_module_assignments(root: Any, lang: str):
    """Yields (name_node, value_node, statement_node) for module-level `NAME = value` bindings."""
    for stmt in root.children:
        inner = stmt
        if inner.type == "export_statement":
            inner = next((c for c in inner.children if c.type in ("lexical_declaration", "variable_declaration")), inner)
        if lang == "python":
            if inner.type == "expression_statement":
                for c in inner.children:
                    if c.type == "assignment":
                        left, right = c.child_by_field_name("left"), c.child_by_field_name("right")
                        if left is not None and right is not None and left.type == "identifier":
                            yield left, right, stmt
        elif inner.type in ("lexical_declaration", "variable_declaration"):
            for decl in inner.children:
                if decl.type == "variable_declarator":
                    name, value = decl.child_by_field_name("name"), decl.child_by_field_name("value")
                    if name is not None and value is not None and name.type == "identifier":
                        yield name, value, stmt


def _fold_string(node: Any, source_bytes: bytes, consts: dict[str, str], depth: int = 0) -> Optional[str]:
    """Statically evaluates string literals, f-strings/template literals and `+` concatenation.

    Identifiers resolve through module-level string constants; anything unknown returns None.
    """
    if node is None or depth > 8:
        return None
    t = node.type
    if t == "identifier":
        return consts.get(_node_text(node, source_bytes))
    if t in ("parenthesized_expression",):
        inner = [c for c in node.children if c.is_named]
        return _fold_string(inner[0], source_bytes, consts, depth + 1) if len(inner) == 1 else None
    if t in ("binary_operator", "binary_expression"):
        op = node.child_by_field_name("operator")
        if op is None or _node_text(op, source_bytes) != "+":
            return None
        left = _fold_string(node.child_by_field_name("left"), source_bytes, consts, depth + 1)
        right = _fold_string(node.child_by_field_name("right"), source_bytes, consts, depth + 1)
        return left + right if left is not None and right is not None else None
    if t in ("string", "template_string"):
        parts: list[str] = []
        for c in node.children:
            if c.type in ("string_content", "string_fragment", "escape_sequence"):
                parts.append(_node_text(c, source_bytes))
            elif c.type in ("interpolation", "template_substitution"):
                exprs = [x for x in c.children if x.is_named and x.type not in ("format_specifier", "type_conversion")]
                if len(exprs) != 1:
                    return None
                val = _fold_string(exprs[0], source_bytes, consts, depth + 1)
                if val is None:
                    return None
                parts.append(val)
        return "".join(parts)
    return None


def _collect_string_constants(root: Any, source_bytes: bytes, lang: str) -> dict[str, str]:
    """Module-level string constants, including ones built from other constants."""
    consts: dict[str, str] = {}
    for name_node, value_node, _ in _iter_module_assignments(root, lang):
        value = _fold_string(value_node, source_bytes, consts)
        if value is not None:
            consts[_node_text(name_node, source_bytes)] = value
    return consts


def _module_constant_name(enclosing: Any, source_bytes: bytes, lang: str) -> Optional[str]:
    """Name bound by a module-level assignment statement, if enclosing is one."""
    if enclosing is None or not _is_module_level(enclosing):
        return None
    root = enclosing.parent if enclosing.parent.type != "export_statement" else enclosing.parent.parent
    for name_node, _, stmt in _iter_module_assignments(root, lang):
        if stmt.id == enclosing.id:
            return _node_text(name_node, source_bytes)
    return None


def _collect_symbol_kinds(root: Any, source_bytes: bytes, lang: str) -> dict[str, set[str]]:
    """Maps defined names to kinds: 'function' (module/top-level callable) or 'method'."""
    kinds: dict[str, set[str]] = defaultdict(set)
    for n in _walk_tree(root):
        if lang == "python":
            if n.type == "function_definition":
                name = n.child_by_field_name("name")
                if name is None:
                    continue
                cur, kind = n.parent, "function"
                while cur is not None:
                    if cur.type == "class_definition":
                        kind = "method"
                        break
                    if cur.type == "function_definition":
                        break
                    cur = cur.parent
                kinds[_node_text(name, source_bytes)].add(kind)
        else:
            if n.type in ("function_declaration", "generator_function_declaration"):
                name = n.child_by_field_name("name")
                if name is not None:
                    kinds[_node_text(name, source_bytes)].add("function")
            elif n.type == "method_definition":
                name = n.child_by_field_name("name")
                if name is not None:
                    kinds[_node_text(name, source_bytes)].add("method")
            elif n.type == "variable_declarator":
                name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
                if name is not None and value is not None and value.type in ("arrow_function", "function_expression", "function"):
                    kinds[_node_text(name, source_bytes)].add("function")
            elif n.type in ("pair", "public_field_definition", "field_definition"):
                key = n.child_by_field_name("key") or n.child_by_field_name("name") or n.child_by_field_name("property")
                value = n.child_by_field_name("value")
                if key is not None and value is not None and value.type in ("arrow_function", "function_expression", "function"):
                    kinds[_node_text(key, source_bytes).strip("\"'")].add("method")
    return kinds


def _collect_module_aliases(root: Any, source_bytes: bytes, lang: str) -> set[str]:
    """Names bound to imported modules/namespaces (receivers whose attributes are module members)."""
    aliases: set[str] = set()
    for n in _walk_tree(root):
        if lang == "python":
            if n.type == "import_statement":
                for c in n.children:
                    if c.type == "dotted_name":
                        aliases.add(_node_text(c, source_bytes).split(".")[0])
                    elif c.type == "aliased_import":
                        alias = c.child_by_field_name("alias")
                        if alias is not None:
                            aliases.add(_node_text(alias, source_bytes))
            elif n.type == "import_from_statement":
                # `from pkg import mod` may import a module; it is only used as an alias when
                # it appears as a call receiver (`mod.func()`), so including it is safe.
                for c in n.children[3:]:
                    if c.type == "dotted_name":
                        aliases.add(_node_text(c, source_bytes))
                    elif c.type == "aliased_import":
                        alias = c.child_by_field_name("alias")
                        if alias is not None:
                            aliases.add(_node_text(alias, source_bytes))
        else:
            if n.type == "namespace_import":
                ident = next((c for c in n.children if c.type == "identifier"), None)
                if ident is not None:
                    aliases.add(_node_text(ident, source_bytes))
            elif n.type == "import_clause":
                for c in n.children:
                    if c.type == "identifier":  # default import
                        aliases.add(_node_text(c, source_bytes))
            elif n.type == "variable_declarator":
                value = n.child_by_field_name("value")
                name = n.child_by_field_name("name")
                if (
                    value is not None
                    and name is not None
                    and name.type == "identifier"
                    and value.type == "call_expression"
                    and _node_text(value.child_by_field_name("function") or value, source_bytes) == "require"
                ):
                    aliases.add(_node_text(name, source_bytes))
    return aliases


def _collect_import_renames(root: Any, source_bytes: bytes, lang: str) -> dict[str, str]:
    """Local names bound by renaming imports, mapped to the imported name (L-1):
    `from mod import func as f` (Python) and `import { func as f } from "./mod"` (TS/JS)."""
    renames: dict[str, str] = {}
    for n in _walk_tree(root):
        if lang == "python":
            if n.type != "import_from_statement":
                continue
            for c in n.children[3:]:
                if c.type == "aliased_import":
                    name, alias = c.child_by_field_name("name"), c.child_by_field_name("alias")
                    if name is not None and alias is not None:
                        renames[_node_text(alias, source_bytes)] = _node_text(name, source_bytes).split(".")[-1]
        elif n.type == "import_specifier":
            name, alias = n.child_by_field_name("name"), n.child_by_field_name("alias")
            if name is not None and alias is not None:
                renames[_node_text(alias, source_bytes)] = _node_text(name, source_bytes)
    return renames


def _call_target(node: Any, source_bytes: bytes, lang: str) -> tuple[Optional[str], Optional[str]]:
    """Returns (called_name, receiver_text) for a call; receiver is None for bare calls."""
    fn = node.child_by_field_name("function")
    if fn is None:
        return None, None
    if fn.type == "identifier":
        return _node_text(fn, source_bytes), None
    if lang == "python" and fn.type == "attribute":
        attr, obj = fn.child_by_field_name("attribute"), fn.child_by_field_name("object")
    elif lang != "python" and fn.type == "member_expression":
        attr, obj = fn.child_by_field_name("property"), fn.child_by_field_name("object")
    else:
        return None, None
    if attr is None or obj is None:
        return None, None
    return _node_text(attr, source_bytes), _node_text(obj, source_bytes)


def _call_matches_symbol(
    name: str,
    receiver: Optional[str],
    kinds: set[str],
    module_aliases: set[str],
) -> bool:
    """Decides whether a call refers to a traced symbol, using what the symbol is.

    - bare call `f()`: the symbol must be a function (or of unknown kind);
    - `obj.f()`: the symbol must be a method, or `obj` must be an imported module/namespace.
      This keeps `cfg.get(...)` from matching a wrapper function named `get`.
    """
    if receiver is None:
        return not kinds or "function" in kinds
    if "method" in kinds:
        return True
    return receiver in module_aliases and (not kinds or "function" in kinds)


def _unique(changes: Iterable[BreakingChange]) -> list[BreakingChange]:
    """Order-preserving de-duplication by identity (hashing pydantic models dominated large runs)."""
    return list({id(c): c for c in changes}.values())


def _make_target(
    file_path: str,
    language: Lang,
    enclosing_node: Any,
    symbol_name: Optional[str],
    imports_header: str,
    source_bytes: bytes,
    matched_changes: list[BreakingChange],
    is_caller_reference: bool = False,
    is_type_definition: bool = False,
) -> CodeTarget:
    """Create a CodeTarget model with 1-indexed line spans and source snippet."""
    start_line = enclosing_node.start_point.row + 1
    end_line = (
        enclosing_node.end_point.row
        if enclosing_node.end_point.column == 0 and enclosing_node.end_point.row > enclosing_node.start_point.row
        else enclosing_node.end_point.row + 1
    )
    snippet = source_bytes[enclosing_node.start_byte:enclosing_node.end_byte].decode("utf-8", errors="replace")
    return CodeTarget(
        file_path=file_path,
        language=language,
        symbol_name=symbol_name,
        start_line=start_line,
        end_line=end_line,
        imports_header=imports_header,
        snippet=snippet,
        matched_changes=_unique(matched_changes),
        is_caller_reference=is_caller_reference,
        is_type_definition=is_type_definition,
    )


def locate_affected_targets(
    repo_path: Path | str,
    changes: list[BreakingChange],
    max_targets: int | None = 50,
) -> list[CodeTarget]:
    """
    Deterministically locate source code call sites and models affected by breaking changes.

    Pass 1: Direct endpoint URL matches in executable expressions and data model field matches.
    Pass 2: Trace callers and test functions invoking the affected wrapper symbols (2 hops; test
    files are traced into but never traced out of).
    At most `max_targets` targets are returned (None: no cap), direct matches first.
    """
    if not changes:
        return []
    changes = list(dict.fromkeys(changes))  # equal duplicates once, so identity de-dup below is exact

    # Map paths to patterns and breaking changes; `/v1/...` paths also match version-less paths in
    # files scoped to that version (SDKs that keep `/v1` in their base URL).
    path_to_changes: dict[str, list[BreakingChange]] = defaultdict(list)
    for ch in changes:
        path_to_changes[ch.path].append(ch)
    path_patterns: list[tuple[re.Pattern, list[BreakingChange], str | None]] = []
    for p, chs in path_to_changes.items():
        path_patterns.append((_build_path_pattern(p), chs, None))
        versioned = _versioned_suffix(p)
        if versioned:
            path_patterns.append((_build_path_pattern(versioned[1]), chs, versioned[0]))

    # Map field names to breaking changes
    field_to_changes: dict[str, list[BreakingChange]] = defaultdict(list)
    for ch in changes:
        if ch.field_path:
            field_to_changes[ch.field_path].append(ch)
            if "." in ch.field_path:
                field_to_changes[ch.field_path.split(".")[-1]].append(ch)
            if "[" in ch.field_path:
                top_field = ch.field_path.split("[")[0]
                if top_field:
                    field_to_changes[top_field].append(ch)
        if ch.path.startswith("components.schemas."):
            schema_name = ch.path[len("components.schemas."):]
            field_to_changes[schema_name].append(ch)
        if ch.old_value and ch.change_type in (
            ChangeType.REQUEST_FIELD_RENAMED,
            ChangeType.RESPONSE_FIELD_RENAMED,
            ChangeType.RESPONSE_FIELD_REMOVED,
            ChangeType.REQUEST_FIELD_REMOVED,
            ChangeType.SCHEMA_FIELD_REMOVED,
        ):
            field_to_changes[ch.old_value].append(ch)
            if "." in ch.old_value:
                field_to_changes[ch.old_value.split(".")[-1]].append(ch)

    # Walk repository and parse supported files
    repo_dir = Path(repo_path).resolve()
    parsed_files: list[tuple[str, Lang, bytes, Any, str]] = []
    file_versions: dict[str, set[str]] = {}
    file_defs: dict[str, set[str]] = {}
    file_consts: dict[str, dict[str, str]] = {}
    file_aliases: dict[str, set[str]] = {}
    file_renames: dict[str, dict[str, str]] = {}
    symbol_kinds: dict[str, set[str]] = defaultdict(set)

    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]
        for file in sorted(files):
            ext = os.path.splitext(file)[1]
            # Ambient declarations (often generated, e.g. worker-configuration.d.ts) hold no call sites.
            if ext not in SUPPORTED_EXTS or file.endswith((".d.ts", ".d.mts", ".d.cts")):
                continue
            full_path = Path(root) / file
            rel_path = full_path.relative_to(repo_dir).as_posix()
            lang, parser_type = SUPPORTED_EXTS[ext]
            source_bytes = full_path.read_bytes()
            parser = (
                _PY_PARSER
                if parser_type == "py"
                else (_TSX_PARSER if parser_type == "tsx" else _TS_PARSER)
            )
            tree = parser.parse(source_bytes)
            imports_header = _extract_imports_header(tree.root_node, source_bytes, lang)
            parsed_files.append((rel_path, lang, source_bytes, tree, imports_header))
            file_consts[rel_path] = _collect_string_constants(tree.root_node, source_bytes, lang)
            file_aliases[rel_path] = _collect_module_aliases(tree.root_node, source_bytes, lang)
            file_renames[rel_path] = _collect_import_renames(tree.root_node, source_bytes, lang)
            file_versions[rel_path] = _file_api_versions(rel_path, source_bytes)
            kinds_here = _collect_symbol_kinds(tree.root_node, source_bytes, lang)
            file_defs[rel_path] = set(kinds_here)
            for name, kinds in kinds_here.items():
                symbol_kinds[name].update(kinds)

    def _match_paths(text: str, versions: set[str]) -> list[BreakingChange]:
        found: list[BreakingChange] = []
        for pat, chs, version in path_patterns:
            if (version is None or version in versions) and pat.search(text):
                found.extend(chs)
        return found

    def _match_call_site(node: Any, rel_path: str, lang: str, source_bytes: bytes) -> list[BreakingChange]:
        """Endpoint changes hit by a URL string/concatenation, minus those whose HTTP method differs
        from one visible at the call (`Route("GET", ...)` is not a `POST` call site)."""
        versions = file_versions[rel_path]
        is_concat = node.type in ("binary_operator", "binary_expression")
        matched = [] if is_concat else _match_paths(_node_text(node, source_bytes), versions)
        if not matched:
            folded = _fold_string(node, source_bytes, file_consts[rel_path])
            if folded is not None and (is_concat or folded != _node_text(node, source_bytes)):
                matched = _match_paths(folded, versions)
        verb = _visible_http_method(node, source_bytes, lang) if matched else None
        if verb:
            matched = [c for c in matched if not c.method or c.method.upper() == verb]
        return matched

    constant_symbols: set[str] = set()

    # Pass 1: Direct Call Sites & Data Models
    targets: list[CodeTarget] = []
    for rel_path, lang, source_bytes, tree, imports_header in parsed_files:
        for node in _walk_tree(tree.root_node):
            if lang == "python":
                is_concat = (
                    node.type == "binary_operator"
                    and not (node.parent is not None and node.parent.type == "binary_operator")
                )
                if (node.type == "string" or is_concat) and _is_executable_py(node):
                    matched = _match_call_site(node, rel_path, lang, source_bytes)
                    if matched:
                        enclosing, sym = _get_enclosing_definition(node, "python", source_bytes)
                        if sym is None:
                            sym = _module_constant_name(enclosing, source_bytes, lang)
                            if sym:
                                constant_symbols.add(sym)
                        targets.append(
                            _make_target(
                                rel_path,
                                lang,
                                enclosing,
                                sym,
                                imports_header,
                                source_bytes,
                                matched,
                                is_caller_reference=False,
                            )
                        )
                elif node.type == "class_definition":
                    sup = node.child_by_field_name("superclasses")
                    sup_text = sup.text.decode("utf-8", errors="replace") if sup else ""
                    decorators = (
                        " ".join(
                            _node_text(d, source_bytes)
                            for d in node.parent.children
                            if d.type == "decorator"
                        )
                        if node.parent is not None and node.parent.type == "decorated_definition"
                        else ""
                    )
                    is_model = any(b in sup_text for b in _PY_MODEL_BASES) or any(
                        re.search(rf"@\s*{re.escape(d)}\b", decorators) for d in _PY_MODEL_DECORATORS
                    )
                    fields = _extract_py_class_fields(node)
                    matched_model_changes = []
                    for f in fields:
                        if f in field_to_changes:
                            matched_model_changes.extend(field_to_changes[f])
                    # Only real data models: a plain class that happens to have an attribute
                    # named like a changed field (e.g. a RetryPolicy.timeout) is not a target.
                    if matched_model_changes and is_model:
                        enclosing = (
                            node.parent if (node.parent and node.parent.type == "decorated_definition") else node
                        )
                        name_node = node.child_by_field_name("name")
                        sym = name_node.text.decode("utf-8", errors="replace") if name_node else None
                        targets.append(
                            _make_target(
                                rel_path,
                                lang,
                                enclosing,
                                sym,
                                imports_header,
                                source_bytes,
                                matched_model_changes,
                                is_caller_reference=False,
                                is_type_definition=True,
                            )
                        )
            else:  # typescript / javascript
                is_concat = (
                    node.type == "binary_expression"
                    and not (node.parent is not None and node.parent.type == "binary_expression")
                )
                if (node.type in ("string", "template_string") or is_concat) and _is_executable_ts(node):
                    matched = _match_call_site(node, rel_path, lang, source_bytes)
                    if matched:
                        enclosing, sym = _get_enclosing_definition(node, "typescript", source_bytes)
                        if sym is None:
                            sym = _module_constant_name(enclosing, source_bytes, lang)
                            if sym:
                                constant_symbols.add(sym)
                        targets.append(
                            _make_target(
                                rel_path,
                                lang,
                                enclosing,
                                sym,
                                imports_header,
                                source_bytes,
                                matched,
                                is_caller_reference=False,
                            )
                        )
                elif node.type in ("interface_declaration", "type_alias_declaration"):
                    fields = _extract_ts_model_fields(node)
                    matched_model_changes = []
                    for f in fields:
                        if f in field_to_changes:
                            matched_model_changes.extend(field_to_changes[f])
                    if matched_model_changes:
                        enclosing = (
                            node.parent if (node.parent and node.parent.type == "export_statement") else node
                        )
                        name_node = node.child_by_field_name("name")
                        sym = name_node.text.decode("utf-8", errors="replace") if name_node else None
                        targets.append(
                            _make_target(
                                rel_path,
                                lang,
                                enclosing,
                                sym,
                                imports_header,
                                source_bytes,
                                matched_model_changes,
                                is_caller_reference=False,
                                is_type_definition=True,
                            )
                        )

        # Include referenced sibling types/interfaces in the same file
        sibling_defs: dict[str, tuple[Any, Any]] = {}
        for n in _walk_tree(tree.root_node):
            if lang == "python":
                if n.type == "class_definition":
                    name_n = n.child_by_field_name("name")
                    if name_n:
                        s_name = name_n.text.decode("utf-8", errors="replace")
                        enc = n.parent if (n.parent and n.parent.type == "decorated_definition") else n
                        sibling_defs[s_name] = (n, enc)
            else:
                if n.type in ("interface_declaration", "type_alias_declaration", "class_declaration"):
                    name_n = n.child_by_field_name("name")
                    if name_n:
                        s_name = name_n.text.decode("utf-8", errors="replace")
                        enc = n.parent if (n.parent and n.parent.type == "export_statement") else n
                        sibling_defs[s_name] = (n, enc)

        sibling_refs: dict[str, set[str]] = defaultdict(set)
        for s_name, (decl_n, _) in sibling_defs.items():
            for ref_n in _walk_tree(decl_n):
                if (lang == "python" and ref_n.type == "identifier") or (
                    lang != "python" and ref_n.type in ("identifier", "type_identifier")
                ):
                    ident = ref_n.text.decode("utf-8", errors="replace")
                    if ident in sibling_defs and ident != s_name:
                        sibling_refs[s_name].add(ident)

        matched_syms = [
            t.symbol_name
            for t in targets
            if t.file_path == rel_path and t.is_type_definition and t.symbol_name in sibling_defs
        ]
        queue = list(matched_syms)
        referenced_syms: set[str] = set()
        while queue:
            curr = queue.pop(0)
            for r in sibling_refs.get(curr, ()):
                if r not in referenced_syms:
                    referenced_syms.add(r)
                    queue.append(r)

        existing_syms = {t.symbol_name for t in targets if t.file_path == rel_path}
        for ref_sym in referenced_syms:
            if ref_sym not in existing_syms and ref_sym in sibling_defs:
                decl_node, enc_node = sibling_defs[ref_sym]
                parent_changes = [
                    c
                    for t in targets
                    if t.file_path == rel_path and t.is_type_definition
                    for c in t.matched_changes
                ]
                targets.append(
                    _make_target(
                        rel_path,
                        lang,
                        enc_node,
                        ref_sym,
                        imports_header,
                        source_bytes,
                        parent_changes or changes,
                        is_caller_reference=False,
                        is_type_definition=True,
                    )
                )

    # Pass 2: Caller & Test Reference Tracing (transitive fixed-point search).
    # Every file is walked once into a name -> references index; each hop is then a dict lookup.
    symbol_to_changes: dict[str, dict[int, BreakingChange]] = defaultdict(dict)
    for t in targets:
        if t.symbol_name and not _is_test_file(t.file_path):  # never fan out from test files
            symbol_to_changes[t.symbol_name].update((id(c), c) for c in t.matched_changes)

    # name -> [(file index, node, kind, receiver, raw called name)]
    refs: dict[str, list[tuple[int, Any, str, str | None, str]]] = defaultdict(list)
    for file_idx, (rel_path, lang, source_bytes, tree, imports_header) in enumerate(parsed_files):
        aliases = file_aliases[rel_path]
        renames = file_renames[rel_path]
        call_type = "call" if lang == "python" else "call_expression"
        for node in _walk_tree(tree.root_node):
            if node.type == call_type:
                called, receiver = _call_target(node, source_bytes, lang)
                if not called:
                    continue
                generic = called.lower() in GENERIC_METHOD_NAMES or (called.startswith("__") and called.endswith("__"))
                if generic and not (
                    receiver in aliases  # `api.get(...)` on an imported module
                    if receiver is not None
                    # bare `get(...)`: defined here or imported by name
                    else called in file_defs[rel_path] or called in renames
                    or re.search(rf"\b{re.escape(called)}\b", imports_header)
                ):
                    continue
                refs[called].append((file_idx, node, "call", receiver, called))
                renamed = renames.get(called) if receiver is None else None
                if renamed and renamed != called:  # `from m import f as g; g()` (L-1)
                    refs[renamed].append((file_idx, node, "call", None, called))
            elif node.type == "identifier" and constant_symbols:
                name = _node_text(node, source_bytes)
                if name not in constant_symbols:
                    continue
                parent = node.parent
                is_definition = parent is not None and (
                    (parent.type == "assignment" and parent.child_by_field_name("left") == node)
                    or (parent.type == "variable_declarator" and parent.child_by_field_name("name") == node)
                )
                visible = name in file_consts[rel_path] or re.search(rf"\b{re.escape(name)}\b", imports_header)
                if not is_definition and visible:
                    refs[name].append((file_idx, node, "const", None, name))
            elif node.type in ("attribute", "member_expression") and constant_symbols:
                attr = node.child_by_field_name("attribute" if lang == "python" else "property")
                obj = node.child_by_field_name("object")
                if attr is None or obj is None:
                    continue
                name = _node_text(attr, source_bytes)
                is_call_fn = node.parent is not None and node.parent.type == call_type
                if not is_call_fn and name in constant_symbols and _node_text(obj, source_bytes) in aliases:
                    refs[name].append((file_idx, node, "const", None, name))

    known_symbols = set(symbol_to_changes.keys())
    symbols_to_search = set(symbol_to_changes.keys())

    max_depth = 2
    for _ in range(max_depth):
        if not symbols_to_search:
            break
        hits: list[tuple[int, int, int, int, str, Any]] = []
        for name in symbols_to_search:
            for file_idx, node, kind, receiver, raw in refs.get(name, ()):
                if kind == "call":
                    if raw != name and raw in symbols_to_search:
                        continue  # the call's own name is traced; the import rename does not apply
                    if name in constant_symbols or not _call_matches_symbol(
                        name, receiver, symbol_kinds.get(name, set()), file_aliases[parsed_files[file_idx][0]]
                    ):
                        continue
                hits.append((file_idx, node.start_byte, -node.end_byte, len(hits), name, node))

        new_targets: list[CodeTarget] = []
        new_symbols: set[str] = set()
        for file_idx, _start, _end, _seq, referenced, node in sorted(hits, key=lambda h: h[:4]):
            rel_path, lang, source_bytes, _tree, imports_header = parsed_files[file_idx]
            enclosing, sym = _get_enclosing_definition(node, lang, source_bytes)
            if enclosing is not None and _module_constant_name(enclosing, source_bytes, lang) == referenced:
                continue
            t = _make_target(
                rel_path,
                lang,
                enclosing,
                sym,
                imports_header,
                source_bytes,
                list(symbol_to_changes[referenced].values()),
                is_caller_reference=True,
            )
            new_targets.append(t)
            if sym and sym not in known_symbols and not _is_test_file(rel_path):
                new_symbols.add(sym)
                symbol_to_changes[sym].update(symbol_to_changes[referenced])

        targets.extend(new_targets)
        known_symbols.update(new_symbols)
        symbols_to_search = new_symbols

    # Deduplicate overlapping targets on (file_path, start_line, end_line)
    target_map: dict[tuple[str, int, int], CodeTarget] = {}
    for t in targets:
        key = (t.file_path, t.start_line, t.end_line)
        if key not in target_map:
            target_map[key] = t
        else:
            existing = target_map[key]
            merged_changes = _unique(existing.matched_changes + t.matched_changes)
            # Direct site takes precedence over caller reference
            is_caller = existing.is_caller_reference and t.is_caller_reference
            is_type = existing.is_type_definition or t.is_type_definition
            sym = existing.symbol_name or t.symbol_name
            target_map[key] = CodeTarget(
                file_path=existing.file_path,
                language=existing.language,
                symbol_name=sym,
                start_line=existing.start_line,
                end_line=existing.end_line,
                imports_header=existing.imports_header,
                snippet=existing.snippet,
                matched_changes=merged_changes,
                is_caller_reference=is_caller,
                is_type_definition=is_type,
            )

    located = sorted(target_map.values(), key=lambda x: (x.file_path, x.start_line, x.end_line))
    if max_targets is not None and len(located) > max_targets:
        # Non-test code first; within it direct endpoint matches, then models, then callers.
        ranked = sorted(located, key=lambda t: (_is_test_file(t.file_path), t.is_caller_reference, t.is_type_definition))
        keep = {id(t) for t in ranked[:max_targets]}
        print(
            f"   ⚠️  Located {len(located)} affected code targets; keeping the {max_targets} highest-priority "
            "ones (direct endpoint matches first, then non-test callers). The rest need manual review.",
            flush=True,
        )
        located = [t for t in located if id(t) in keep]
    return located


# Field names so common that matching a model attribute by name alone says nothing.
GENERIC_FIELD_NAMES = frozenset({
    "id", "status", "name", "type", "data", "code", "value", "key", "message", "error", "result",
    "results", "items", "url", "state", "kind", "label", "description", "created", "updated",
})


def _field_leaf(change: BreakingChange) -> str:
    return re.split(r"[.\[\]]+", (change.field_path or "").strip(".[]"))[-1]


def filter_low_confidence_targets(targets: list[CodeTarget]) -> tuple[list[CodeTarget], int]:
    """Drops targets tied to their changes only by a generic field name (`id`, `status`, ...).

    A change is a weak link when its field leaf is generic, no direct call site in the repo hits
    its endpoint path, and, for schema changes, no target is named after the schema. A target is
    dropped only when every one of its matched changes is a weak link. Direct endpoint call sites
    are never dropped. Returns (kept_targets, filtered_count).
    """
    direct = [t for t in targets if not t.is_type_definition and not t.is_caller_reference]
    hit_paths = {c.path for t in direct for c in t.matched_changes}
    symbols = {t.symbol_name for t in targets if t.symbol_name}

    def strong(change: BreakingChange) -> bool:
        if not change.field_path or _field_leaf(change).lower() not in GENERIC_FIELD_NAMES:
            return True
        if change.path in hit_paths:
            return True
        return change.path.startswith("components.schemas.") and change.path.rsplit(".", 1)[-1] in symbols

    kept = [
        t for t in targets
        if (not t.is_type_definition and not t.is_caller_reference) or any(strong(c) for c in t.matched_changes)
    ]
    return kept, len(targets) - len(kept)

