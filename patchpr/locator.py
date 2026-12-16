"""Tree-sitter multi-language AST locator for breaking API change call sites and data models."""

from collections import defaultdict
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

IGNORED_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}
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


def _build_path_pattern(openapi_path: str) -> re.Pattern:
    """Build a regex pattern to match parameterized OpenAPI paths in source strings."""
    parts = re.split(r"\{[^{}]+\}", openapi_path.strip())
    # Placeholder matches f-string {uid}, JS template ${userId}, or concrete path segments
    placeholder = r'(?:\{[^{}]*\}|\$\{[^{}]*\}|[^/"\'`\s?#]+)'
    escaped = [re.escape(p) for p in parts]
    pattern = placeholder.join(escaped)
    boundary_end = r'(?=[/"\'`\s?#)}]|}|$)'
    full_pattern = rf"(?:^|[^a-zA-Z0-9_-]|://[^/\s\"'`]+){pattern}{boundary_end}"
    return re.compile(full_pattern)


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
        matched_changes=list(dict.fromkeys(matched_changes)),
        is_caller_reference=is_caller_reference,
        is_type_definition=is_type_definition,
    )


def locate_affected_targets(repo_path: Path | str, changes: list[BreakingChange]) -> list[CodeTarget]:
    """
    Deterministically locate source code call sites and models affected by breaking changes.

    Pass 1: Direct endpoint URL matches in executable expressions and data model field matches.
    Pass 2: Trace callers and test functions invoking the affected wrapper symbols.
    """
    if not changes:
        return []

    # Map paths to patterns and breaking changes
    path_to_changes: dict[str, list[BreakingChange]] = defaultdict(list)
    for ch in changes:
        path_to_changes[ch.path].append(ch)
    path_patterns: list[tuple[re.Pattern, list[BreakingChange]]] = [
        (_build_path_pattern(p), chs) for p, chs in path_to_changes.items()
    ]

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
    file_consts: dict[str, dict[str, str]] = {}
    file_aliases: dict[str, set[str]] = {}
    file_renames: dict[str, dict[str, str]] = {}
    symbol_kinds: dict[str, set[str]] = defaultdict(set)

    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".git")]
        for file in sorted(files):
            ext = os.path.splitext(file)[1]
            if ext not in SUPPORTED_EXTS:
                continue
            full_path = Path(root) / file
            if any(part in IGNORED_DIRS for part in full_path.parts):
                continue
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
            for name, kinds in _collect_symbol_kinds(tree.root_node, source_bytes, lang).items():
                symbol_kinds[name].update(kinds)

    def _match_paths(text: str) -> list[BreakingChange]:
        found: list[BreakingChange] = []
        for pat, chs in path_patterns:
            if pat.search(text):
                found.extend(chs)
        return found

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
                    matched = [] if is_concat else _match_paths(_node_text(node, source_bytes))
                    if not matched:
                        folded = _fold_string(node, source_bytes, file_consts[rel_path])
                        if folded is not None and (is_concat or folded != _node_text(node, source_bytes)):
                            matched = _match_paths(folded)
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
                    matched = [] if is_concat else _match_paths(_node_text(node, source_bytes))
                    if not matched:
                        folded = _fold_string(node, source_bytes, file_consts[rel_path])
                        if folded is not None and (is_concat or folded != _node_text(node, source_bytes)):
                            matched = _match_paths(folded)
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

    # Pass 2: Caller & Test Reference Tracing (transitive fixed-point search)
    symbol_to_changes: dict[str, list[BreakingChange]] = defaultdict(list)
    for t in targets:
        if t.symbol_name:
            symbol_to_changes[t.symbol_name].extend(t.matched_changes)

    known_symbols = set(symbol_to_changes.keys())
    symbols_to_search = set(symbol_to_changes.keys())

    max_depth = 5
    for _ in range(max_depth):
        if not symbols_to_search:
            break
        new_targets: list[CodeTarget] = []
        new_symbols: set[str] = set()

        for rel_path, lang, source_bytes, tree, imports_header in parsed_files:
            aliases = file_aliases[rel_path]
            renames = file_renames[rel_path]
            call_type = "call" if lang == "python" else "call_expression"
            for node in _walk_tree(tree.root_node):
                referenced: Optional[str] = None
                if node.type == call_type:
                    called, receiver = _call_target(node, source_bytes, lang)
                    if called and receiver is None and called not in symbols_to_search:
                        called = renames.get(called, called)  # `from m import f as g; g()` (L-1)
                    if (
                        called
                        and called in symbols_to_search
                        and called not in constant_symbols
                        and _call_matches_symbol(called, receiver, symbol_kinds.get(called, set()), aliases)
                    ):
                        referenced = called
                elif node.type == "identifier" and constant_symbols & symbols_to_search:
                    name = _node_text(node, source_bytes)
                    if name in constant_symbols and name in symbols_to_search:
                        parent = node.parent
                        is_definition = parent is not None and (
                            (parent.type == "assignment" and parent.child_by_field_name("left") == node)
                            or (parent.type == "variable_declarator" and parent.child_by_field_name("name") == node)
                        )
                        visible = name in file_consts[rel_path] or re.search(
                            rf"\b{re.escape(name)}\b", imports_header
                        )
                        if not is_definition and visible:
                            referenced = name
                elif node.type in ("attribute", "member_expression") and constant_symbols & symbols_to_search:
                    attr = node.child_by_field_name("attribute" if lang == "python" else "property")
                    obj = node.child_by_field_name("object")
                    if attr is not None and obj is not None:
                        name = _node_text(attr, source_bytes)
                        is_call_fn = node.parent is not None and node.parent.type == call_type
                        if (
                            not is_call_fn
                            and name in constant_symbols
                            and name in symbols_to_search
                            and _node_text(obj, source_bytes) in aliases
                        ):
                            referenced = name
                if referenced is None:
                    continue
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
                    symbol_to_changes[referenced],
                    is_caller_reference=True,
                )
                new_targets.append(t)
                if sym and sym not in known_symbols:
                    new_symbols.add(sym)
                    symbol_to_changes[sym].extend(symbol_to_changes[referenced])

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
            merged_changes = list(dict.fromkeys(existing.matched_changes + t.matched_changes))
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

    return sorted(target_map.values(), key=lambda x: (x.file_path, x.start_line, x.end_line))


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

