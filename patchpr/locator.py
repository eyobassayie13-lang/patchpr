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
SUPPORTED_EXTS: dict[str, tuple[Literal["python", "typescript"], str]] = {
    ".py": ("python", "py"),
    ".ts": ("typescript", "ts"),
    ".tsx": ("typescript", "tsx"),
}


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


def _make_target(
    file_path: str,
    language: Literal["python", "typescript"],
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
    parsed_files: list[tuple[str, Literal["python", "typescript"], bytes, Any, str]] = []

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

    # Pass 1: Direct Call Sites & Data Models
    targets: list[CodeTarget] = []
    for rel_path, lang, source_bytes, tree, imports_header in parsed_files:
        for node in _walk_tree(tree.root_node):
            if lang == "python":
                if node.type == "string" and _is_executable_py(node):
                    text = source_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace")
                    matched = []
                    for pat, chs in path_patterns:
                        if pat.search(text):
                            matched.extend(chs)
                    if matched:
                        enclosing, sym = _get_enclosing_definition(node, "python", source_bytes)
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
                    is_model = (
                        "BaseModel" in sup_text
                        or "TypedDict" in sup_text
                        or (
                            node.parent
                            and node.parent.type == "decorated_definition"
                            and "dataclass" in node.parent.text.decode("utf-8", errors="replace")
                        )
                    )
                    fields = _extract_py_class_fields(node)
                    matched_model_changes = []
                    for f in fields:
                        if f in field_to_changes:
                            matched_model_changes.extend(field_to_changes[f])
                    if matched_model_changes and (is_model or fields):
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
            else:  # typescript
                if node.type in ("string", "template_string") and _is_executable_ts(node):
                    text = source_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace")
                    matched = []
                    for pat, chs in path_patterns:
                        if pat.search(text):
                            matched.extend(chs)
                    if matched:
                        enclosing, sym = _get_enclosing_definition(node, "typescript", source_bytes)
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
            for node in _walk_tree(tree.root_node):
                if lang == "python":
                    if node.type == "call":
                        called = _get_called_symbol_py(node)
                        if called and called in symbols_to_search:
                            enclosing, sym = _get_enclosing_definition(node, "python", source_bytes)
                            t = _make_target(
                                rel_path,
                                lang,
                                enclosing,
                                sym,
                                imports_header,
                                source_bytes,
                                symbol_to_changes[called],
                                is_caller_reference=True,
                            )
                            new_targets.append(t)
                            if sym and sym not in known_symbols:
                                new_symbols.add(sym)
                                symbol_to_changes[sym].extend(symbol_to_changes[called])
                else:  # typescript
                    if node.type == "call_expression":
                        called = _get_called_symbol_ts(node)
                        if called and called in symbols_to_search:
                            enclosing, sym = _get_enclosing_definition(node, "typescript", source_bytes)
                            t = _make_target(
                                rel_path,
                                lang,
                                enclosing,
                                sym,
                                imports_header,
                                source_bytes,
                                symbol_to_changes[called],
                                is_caller_reference=True,
                            )
                            new_targets.append(t)
                            if sym and sym not in known_symbols:
                                new_symbols.add(sym)
                                symbol_to_changes[sym].extend(symbol_to_changes[called])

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
