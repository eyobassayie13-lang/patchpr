"""Deterministic OpenAPI 3.0/3.1 breaking change differ."""

from collections import defaultdict
import difflib
import hashlib
import json
from pathlib import Path
from typing import Any
import yaml

from patchpr.models import BreakingChange, ChangeType

HTTP_METHODS = ("get", "post", "put", "patch", "delete")


def compute_spec_sha256(raw_text: str) -> str:
    """Compute SHA-256 hex digest of raw OpenAPI specification text."""
    return hashlib.sha256(raw_text.encode("utf-8")).hexdigest()


def load_spec_with_sha256(
    source: dict | str | Path, *, allow_local_files: bool = True
) -> tuple[dict, str]:
    """Load an OpenAPI spec and return (parsed_dict, sha256_hex)."""
    if isinstance(source, dict):
        canonical = json.dumps(source, sort_keys=True, separators=(",", ":"), default=str)
        return source, compute_spec_sha256(canonical)
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    if isinstance(source, Path):
        if not allow_local_files:
            raise ValueError("Local spec files are not allowed")
        raw_text = source.read_text(encoding="utf-8")
        return yaml.load(raw_text, Loader=loader) or {}, compute_spec_sha256(raw_text)
    if isinstance(source, str):
        if allow_local_files and "\n" not in source and len(source) < 4096:
            path = Path(source)
            if path.is_file():
                raw_text = path.read_text(encoding="utf-8")
                return yaml.load(raw_text, Loader=loader) or {}, compute_spec_sha256(raw_text)
        loaded = yaml.load(source, Loader=loader)
        if isinstance(loaded, dict):
            return loaded, compute_spec_sha256(source)
        raise ValueError("Provided string did not parse into an OpenAPI spec dictionary.")
    raise ValueError(f"Unsupported spec source type: {type(source)}")


def load_spec(source: dict | str | Path, *, allow_local_files: bool = True) -> dict:
    """Load an OpenAPI spec from a dictionary, file path, or YAML/JSON string."""
    if isinstance(source, dict):
        return source
    return load_spec_with_sha256(source, allow_local_files=allow_local_files)[0]


def _resolve_ref(spec: dict, schema: Any, visited: set[str] | None = None) -> Any:
    """Safely resolves local '#/components/...' $ref pointers with cycle protection."""
    if not isinstance(schema, dict) or "$ref" not in schema:
        return schema

    if visited is None:
        visited = set()

    ref = schema["$ref"]
    if ref in visited:
        # Prevent infinite recursion on circular schemas
        return {k: v for k, v in schema.items() if k != "$ref"}

    chain = visited | {ref}

    if not isinstance(ref, str) or not ref.startswith("#/"):
        return schema

    parts = ref[2:].split("/")
    current = spec
    for part in parts:
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return schema

    resolved = _resolve_ref(spec, current, chain)
    if isinstance(resolved, dict):
        return {**resolved, **{k: v for k, v in schema.items() if k != "$ref"}}
    return resolved


def _normalize_type(raw_type: Any) -> str | None:
    """Extract canonical type string, normalizing OpenAPI 3.1 type arrays (e.g. ['string', 'null'])."""
    if isinstance(raw_type, str):
        return raw_type
    if isinstance(raw_type, (list, tuple, set)):
        non_null = sorted(str(t) for t in raw_type if t != "null")
        if not non_null:
            return "null"
        if len(non_null) == 1:
            return non_null[0]
        return "/".join(non_null)
    return None


def _get_schema_type(schema: Any) -> str | None:
    """Determines canonical type for schema, supporting OpenAPI 3.0/3.1 nullables and objects."""
    if not isinstance(schema, dict):
        return None

    if "type" in schema:
        norm = _normalize_type(schema["type"])
        if norm:
            return norm

    if "const" in schema:
        c = schema["const"]
        if isinstance(c, bool):
            return "boolean"
        if isinstance(c, int):
            return "integer"
        if isinstance(c, float):
            return "number"
        if isinstance(c, str):
            return "string"

    if "enum" in schema and isinstance(schema["enum"], (list, tuple)) and schema["enum"]:
        first = schema["enum"][0]
        if isinstance(first, bool):
            return "boolean"
        if isinstance(first, int):
            return "integer"
        if isinstance(first, float):
            return "number"
        if isinstance(first, str):
            return "string"

    for union_key in ("anyOf", "oneOf"):
        if union_key in schema and isinstance(schema[union_key], list):
            non_null = [b for b in schema[union_key] if isinstance(b, dict) and b.get("type") != "null"]
            if len(non_null) == 1:
                return _get_schema_type(non_null[0])

    if "properties" in schema:
        return "object"
    if "items" in schema:
        return "array"

    return None


def _normalize_schema(
    spec: dict,
    schema: Any,
    visited: set[str] | None = None,
    norm_cache: dict[tuple[int, str], dict] | None = None,
) -> dict:
    """Resolve refs, unwrap 3.1 nullable unions, and merge allOf schemas into a flattened representation."""
    if not isinstance(schema, dict):
        return {}

    ref = schema.get("$ref")
    cache_key = (id(spec), ref) if (isinstance(ref, str) and norm_cache is not None) else None
    if cache_key is not None and not visited and cache_key in norm_cache:
        return norm_cache[cache_key]

    resolved_schema = _resolve_ref(spec, schema, visited)
    if not isinstance(resolved_schema, dict):
        return {}

    # OpenAPI 3.1 nullable pattern: anyOf / oneOf with [{"type": "..."}, {"type": "null"}]
    for union_key in ("anyOf", "oneOf"):
        if union_key in resolved_schema and isinstance(resolved_schema[union_key], list):
            non_null = [
                b for b in resolved_schema[union_key]
                if isinstance(b, dict) and b.get("type") != "null"
            ]
            if len(non_null) == 1:
                inner = _normalize_schema(spec, non_null[0], visited, norm_cache)
                base = {k: v for k, v in resolved_schema.items() if k != union_key}
                res = {**inner, **base}
                if cache_key is not None and not visited:
                    norm_cache[cache_key] = res
                return res

    if "allOf" in resolved_schema:
        merged_props: dict[str, Any] = {}
        merged_required: list[str] = []
        schema_type = resolved_schema.get("type")

        for sub in resolved_schema["allOf"]:
            sub_norm = _normalize_schema(spec, sub, visited, norm_cache)
            if "properties" in sub_norm and isinstance(sub_norm["properties"], dict):
                merged_props.update(sub_norm["properties"])
            if "required" in sub_norm and isinstance(sub_norm["required"], list):
                merged_required.extend(sub_norm["required"])
            if not schema_type and "type" in sub_norm:
                schema_type = sub_norm["type"]

        base = {k: v for k, v in resolved_schema.items() if k != "allOf"}
        base["type"] = schema_type or ("object" if (merged_props or base.get("properties")) else "object")
        base["properties"] = {**merged_props, **base.get("properties", {})}
        base["required"] = sorted(set(merged_required + base.get("required", [])))
        if cache_key is not None and not visited:
            norm_cache[cache_key] = base
        return base

    if cache_key is not None and not visited:
        norm_cache[cache_key] = resolved_schema
    return resolved_schema


def _extract_media_schema(spec: dict, container: dict | None) -> dict | None:
    """Extract application/json schema from requestBody or response object."""
    if not isinstance(container, dict):
        return None
    resolved = _resolve_ref(spec, container)
    if not isinstance(resolved, dict):
        return None

    content = resolved.get("content", {})
    if not isinstance(content, dict):
        return None

    for media_type, media_obj in content.items():
        if "json" in media_type.lower() and isinstance(media_obj, dict):
            media_resolved = _resolve_ref(spec, media_obj)
            if isinstance(media_resolved, dict) and "schema" in media_resolved:
                return media_resolved["schema"]
    for media_type, media_obj in content.items():
        if isinstance(media_obj, dict):
            media_resolved = _resolve_ref(spec, media_obj)
            if isinstance(media_resolved, dict) and "schema" in media_resolved:
                return media_resolved["schema"]
    return None


def _collect_parameters(spec: dict, path_item: dict, operation: dict) -> list[dict]:
    """Collect and resolve parameters defined at path and operation levels."""
    raw_params = []
    if "parameters" in path_item and isinstance(path_item["parameters"], list):
        raw_params.extend(path_item["parameters"])
    if "parameters" in operation and isinstance(operation["parameters"], list):
        raw_params.extend(operation["parameters"])

    resolved: list[dict] = []
    for param in raw_params:
        res = _resolve_ref(spec, param)
        if isinstance(res, dict) and "name" in res:
            resolved.append(res)
    return resolved


def _diff_parameters(
    method: str,
    path: str,
    old_params: list[dict],
    new_params: list[dict],
) -> list[BreakingChange]:
    """Check for newly added required parameters."""
    changes: list[BreakingChange] = []
    old_map = {(p["name"], p.get("in", "query")): p for p in old_params}

    for new_p in new_params:
        name = new_p["name"]
        loc = new_p.get("in", "query")
        key = (name, loc)
        is_required = bool(new_p.get("required", False) or loc == "path")

        if not is_required:
            continue

        if key not in old_map:
            changes.append(
                BreakingChange(
                    change_type=ChangeType.REQUIRED_PARAM_ADDED,
                    method=method,
                    path=path,
                    field_path=name,
                    old_value=None,
                    new_value="required",
                    summary=f"Required {loc} parameter '{name}' was added",
                )
            )
        else:
            old_p = old_map[key]
            old_required = bool(old_p.get("required", False) or loc == "path")
            if not old_required:
                changes.append(
                    BreakingChange(
                        change_type=ChangeType.REQUIRED_PARAM_ADDED,
                        method=method,
                        path=path,
                        field_path=name,
                        old_value="optional",
                        new_value="required",
                        summary=f"{loc.capitalize()} parameter '{name}' became required",
                    )
                )

    return changes


def _detect_field_renames(
    old_spec: dict,
    new_spec: dict,
    old_props: dict[str, Any],
    new_props: dict[str, Any],
    removed_names: set[str],
    added_names: set[str],
    ctx: Any = None,
) -> list[tuple[str, str]]:
    """Heuristic matching for renamed fields within the same schema level."""
    if not removed_names or not added_names:
        return []

    norm_cache = getattr(ctx, "norm_cache", None) if ctx else None
    old_types = {
        name: _get_schema_type(_normalize_schema(old_spec, old_props.get(name, {}), norm_cache=norm_cache))
        for name in removed_names
    }
    new_types = {
        name: _get_schema_type(_normalize_schema(new_spec, new_props.get(name, {}), norm_cache=norm_cache))
        for name in added_names
    }

    candidates = []
    for old_name in sorted(removed_names):
        old_type = old_types.get(old_name)

        for new_name in sorted(added_names):
            new_type = new_types.get(new_name)

            if old_type == new_type:
                ratio = difflib.SequenceMatcher(None, old_name, new_name).ratio()
                substring = (old_name in new_name) or (new_name in old_name)
                score = ratio + (0.5 if substring else 0.0)
                candidates.append((score, ratio, substring, old_name, new_name))

    candidates.sort(key=lambda c: c[0], reverse=True)
    matched_old = set()
    matched_new = set()
    renames = []

    for score, ratio, substring, old_name, new_name in candidates:
        if old_name in matched_old or new_name in matched_new:
            continue
        if substring or ratio >= 0.5 or (len(removed_names) == 1 and len(added_names) == 1 and (substring or ratio >= 0.35)):
            renames.append((old_name, new_name))
            matched_old.add(old_name)
            matched_new.add(new_name)

    return renames


def _summarize_schema_properties(
    spec: dict,
    schema: Any,
    depth: int = 0,
    visited_refs: set[str] | None = None,
) -> str:
    """Recursively formats a compact summary of schema properties, e.g. '{model: string, metadata: {user_id: string}}'."""
    if depth > 4 or not schema:
        return "any"
    if visited_refs is None:
        visited_refs = set()
    child_visited = set(visited_refs)
    if isinstance(schema, dict) and "$ref" in schema and isinstance(schema["$ref"], str):
        ref = schema["$ref"]
        if ref in visited_refs:
            return "object"
        child_visited.add(ref)
    norm = _normalize_schema(spec, schema, visited_refs)
    if not isinstance(norm, dict):
        return "any"

    props = norm.get("properties", {})
    if props:
        parts = []
        for k in sorted(props.keys()):
            v = props[k]
            v_norm = _normalize_schema(spec, v, child_visited) if isinstance(v, dict) else {}
            v_type = _get_schema_type(v_norm) or "any"
            if v_type == "object" and v_norm.get("properties"):
                inner = _summarize_schema_properties(spec, v_norm, depth + 1, child_visited)
                parts.append(f"{k}: {inner}")
            elif v_type == "array" and v_norm.get("items"):
                items_norm = _normalize_schema(spec, v_norm["items"], child_visited) if isinstance(v_norm["items"], dict) else {}
                item_type = _get_schema_type(items_norm) or "any"
                if item_type == "object" and items_norm.get("properties"):
                    inner = _summarize_schema_properties(spec, items_norm, depth + 1, child_visited)
                    parts.append(f"{k}: [{inner}]")
                else:
                    parts.append(f"{k}: {item_type}[]")
            else:
                parts.append(f"{k}: {v_type}")
        return "{" + ", ".join(parts) + "}"
    if norm.get("items"):
        items_norm = _normalize_schema(spec, norm["items"], child_visited) if isinstance(norm["items"], dict) else {}
        inner = _summarize_schema_properties(spec, items_norm, depth + 1, child_visited)
        return f"[{inner}]"
    schema_type = _get_schema_type(norm)
    return schema_type or "any"


def _compute_unchanged_schemas(old_components: dict, new_components: dict) -> tuple[set[str], set[str]]:
    """Compute set of component schema names that are provably unchanged (including transitively)."""
    old_schemas = old_components.get("schemas", {}) if isinstance(old_components, dict) else {}
    new_schemas = new_components.get("schemas", {}) if isinstance(new_components, dict) else {}
    if not isinstance(old_schemas, dict):
        old_schemas = {}
    if not isinstance(new_schemas, dict):
        new_schemas = {}

    all_names = set(old_schemas.keys()) | set(new_schemas.keys())
    directly_changed: set[str] = set()

    for name in all_names:
        if name not in old_schemas or name not in new_schemas:
            directly_changed.add(name)
        elif old_schemas[name] != new_schemas[name]:
            directly_changed.add(name)

    reverse_graph: dict[str, set[str]] = defaultdict(set)

    def _find_refs(obj: Any) -> set[str]:
        refs = set()
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "$ref" and isinstance(v, str) and v.startswith("#/components/schemas/"):
                    target = v[len("#/components/schemas/"):].split("/")[0]
                    target = target.replace("~1", "/").replace("~0", "~")
                    refs.add(target)
                else:
                    refs.update(_find_refs(v))
        elif isinstance(obj, list):
            for item in obj:
                refs.update(_find_refs(item))
        return refs

    for name in all_names:
        deps = set()
        if name in old_schemas:
            deps.update(_find_refs(old_schemas[name]))
        if name in new_schemas:
            deps.update(_find_refs(new_schemas[name]))
        for dep in deps:
            reverse_graph[dep].add(name)

    changed_refs = set(directly_changed)
    queue = list(directly_changed)
    while queue:
        curr = queue.pop()
        for parent in reverse_graph.get(curr, ()):
            if parent not in changed_refs:
                changed_refs.add(parent)
                queue.append(parent)

    unchanged_refs = all_names - changed_refs
    return unchanged_refs, changed_refs


def _has_changed_ref(
    schema: Any,
    changed_refs: set[str],
    cache: dict[int, bool] | None = None,
) -> bool:
    """Check if schema contains any $ref pointing to a changed component schema."""
    if not changed_refs or not schema:
        return False
    if cache is not None and isinstance(schema, (dict, list)):
        obj_id = id(schema)
        if obj_id in cache:
            return cache[obj_id]

    res = False
    if isinstance(schema, dict):
        ref = schema.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
            target = ref[len("#/components/schemas/"):].split("/")[0]
            target = target.replace("~1", "/").replace("~0", "~")
            if target in changed_refs:
                res = True
        if not res:
            for k, v in schema.items():
                if k != "$ref" and _has_changed_ref(v, changed_refs, cache):
                    res = True
                    break
    elif isinstance(schema, list):
        for item in schema:
            if _has_changed_ref(item, changed_refs, cache):
                res = True
                break

    if cache is not None and isinstance(schema, (dict, list)):
        cache[id(schema)] = res
    return res


class DiffContext:
    """Shared context for OpenAPI spec diffing: unchanged tracking, cycle protection, and memoization."""

    def __init__(
        self,
        old_spec: dict,
        new_spec: dict,
        unchanged_refs: set[str],
        changed_refs: set[str],
        max_depth: int = 8,
    ) -> None:
        self.old_spec = old_spec
        self.new_spec = new_spec
        self.unchanged_refs = unchanged_refs
        self.changed_refs = changed_refs
        self.max_depth = max_depth
        self.memo: dict[tuple[str, str, str], list[BreakingChange]] = {}
        self.in_progress: set[tuple[str, str, str]] = set()
        self.has_changed_cache: dict[int, bool] = {}
        self.norm_cache: dict[tuple[int, str], dict] = {}


def _ensure_context(
    old_spec: dict,
    new_spec: dict,
    ctx: DiffContext | None,
) -> DiffContext:
    if ctx is not None:
        return ctx
    old_comp = old_spec.get("components", {}) if isinstance(old_spec.get("components"), dict) else {}
    new_comp = new_spec.get("components", {}) if isinstance(new_spec.get("components"), dict) else {}
    unchanged, changed = _compute_unchanged_schemas(old_comp, new_comp)
    return DiffContext(old_spec, new_spec, unchanged, changed)


def _adapt_request_change(
    c: BreakingChange,
    method: str,
    path: str,
    caller_prefix: str,
    req_ctx: str,
) -> BreakingChange:
    f_path = f"{caller_prefix}.{c.field_path}" if (caller_prefix and c.field_path) else (c.field_path or caller_prefix or None)
    if c.change_type == ChangeType.REQUEST_FIELD_REMOVED:
        summary = f"Request field '{f_path}' was removed{req_ctx}"
    elif c.change_type == ChangeType.REQUEST_FIELD_TYPE_CHANGED:
        summary = f"Request field '{f_path or 'body'}' type changed from '{c.old_value}' to '{c.new_value}'{req_ctx}"
    elif c.change_type == ChangeType.REQUIRED_REQUEST_FIELD_ADDED:
        if c.old_value == "optional":
            summary = f"Request field '{f_path}' became required{req_ctx}"
        else:
            summary = f"Required request field '{f_path}' was added{req_ctx}"
    elif c.change_type == ChangeType.REQUEST_FIELD_RENAMED:
        old_f_path = f"{caller_prefix}.{c.old_value}" if caller_prefix else c.old_value
        summary = f"Request field '{old_f_path}' was renamed to '{c.new_value}'{req_ctx}"
    else:
        summary = f"Request field '{f_path}' changed{req_ctx}"

    return BreakingChange(
        change_type=c.change_type,
        method=method,
        path=path,
        field_path=f_path,
        old_value=c.old_value,
        new_value=c.new_value,
        summary=summary,
    )


def _adapt_response_change(
    c: BreakingChange,
    method: str,
    path: str,
    status_code: str,
    caller_prefix: str,
) -> BreakingChange:
    f_path = f"{caller_prefix}.{c.field_path}" if (caller_prefix and c.field_path) else (c.field_path or caller_prefix or None)
    summary = c.summary
    if "from  response" in summary:
        summary = summary.replace("from  response", f"from {status_code} response", 1)
    elif "in  response" in summary:
        summary = summary.replace("in  response", f"in {status_code} response", 1)
    if caller_prefix and c.field_path:
        summary = summary.replace(f"'{c.field_path}'", f"'{f_path}'", 1)
    if caller_prefix and c.change_type == ChangeType.RESPONSE_FIELD_RENAMED and c.old_value:
        old_f_path = f"{caller_prefix}.{c.old_value}"
        summary = summary.replace(f"'{c.old_value}'", f"'{old_f_path}'", 1)

    return BreakingChange(
        change_type=c.change_type,
        method=method,
        path=path,
        field_path=f_path,
        old_value=c.old_value,
        new_value=c.new_value,
        summary=summary,
    )


def _adapt_schema_change(
    c: BreakingChange,
    schema_name: str,
    caller_prefix: str,
) -> BreakingChange:
    f_path = f"{caller_prefix}.{c.field_path}" if (caller_prefix and c.field_path) else (c.field_path or caller_prefix or None)
    if c.change_type == ChangeType.SCHEMA_FIELD_REMOVED:
        summary = f"Schema field '{f_path}' was removed from '{schema_name}'"
    elif c.change_type == ChangeType.SCHEMA_FIELD_TYPE_CHANGED:
        summary = (
            f"Schema field '{f_path}' type changed from '{c.old_value}' to '{c.new_value}' in '{schema_name}'"
            if f_path
            else f"Schema '{schema_name}' type changed from '{c.old_value}' to '{c.new_value}'"
        )
    elif c.change_type == ChangeType.SCHEMA_REQUIRED_FIELD_ADDED:
        if c.old_value == "optional":
            summary = f"Schema field '{f_path}' became required in '{schema_name}'"
        else:
            summary = f"Required schema field '{f_path}' was added to '{schema_name}'"
    else:
        summary = f"Schema field '{f_path}' changed in '{schema_name}'"

    return BreakingChange(
        change_type=c.change_type,
        method="SCHEMA",
        path=f"components.schemas.{schema_name}",
        field_path=f_path,
        old_value=c.old_value,
        new_value=c.new_value,
        summary=summary,
    )


def _diff_request_schema(
    old_spec: dict,
    new_spec: dict,
    method: str,
    path: str,
    old_schema: Any,
    new_schema: Any,
    prefix: str = "",
    depth: int = 0,
    req_ctx: str = "",
    ctx: DiffContext | None = None,
) -> list[BreakingChange]:
    """Recursively compare request schemas."""
    ctx = _ensure_context(old_spec, new_spec, ctx)

    if depth >= ctx.max_depth:
        return []

    # 1. Fast path: exact same $ref pointing to an unchanged schema
    if isinstance(old_schema, dict) and isinstance(new_schema, dict):
        old_ref_str = old_schema.get("$ref")
        new_ref_str = new_schema.get("$ref")
        if (
            old_ref_str
            and old_ref_str == new_ref_str
            and isinstance(old_ref_str, str)
            and old_ref_str.startswith("#/components/schemas/")
        ):
            ref_name = old_ref_str[len("#/components/schemas/"):].split("/")[0].replace("~1", "/").replace("~0", "~")
            if ref_name in ctx.unchanged_refs:
                return []

    # 2. Short-circuit if schemas are structurally identical and contain no changed refs
    if old_schema == new_schema and not _has_changed_ref(old_schema, ctx.changed_refs, ctx.has_changed_cache):
        return []

    # 3. Target request property summary context for downstream patching
    if not req_ctx and (depth == 0 or not prefix) and new_schema:
        summary_str = _summarize_schema_properties(new_spec, new_schema)
        if summary_str and summary_str != "any":
            req_ctx = f" [target request fields: {summary_str}]"

    # 4. Check memoization on $ref
    old_ref = old_schema.get("$ref") if isinstance(old_schema, dict) else None
    new_ref = new_schema.get("$ref") if isinstance(new_schema, dict) else None

    if old_ref and new_ref:
        key = (old_ref, new_ref, "request")
        if key in ctx.in_progress:
            return []
        if key in ctx.memo:
            return [
                _adapt_request_change(c, method, path, prefix, req_ctx)
                for c in ctx.memo[key]
            ]
        old_s_deref = _normalize_schema(ctx.old_spec, old_schema, norm_cache=ctx.norm_cache)
        new_s_deref = _normalize_schema(ctx.new_spec, new_schema, norm_cache=ctx.norm_cache)
        ctx.in_progress.add(key)
        try:
            raw_changes = _diff_request_schema(
                ctx.old_spec,
                ctx.new_spec,
                method="",
                path="",
                old_schema=old_s_deref,
                new_schema=new_s_deref,
                prefix="",
                depth=0,
                req_ctx="",
                ctx=ctx,
            )
        finally:
            ctx.in_progress.remove(key)
        ctx.memo[key] = raw_changes
        return [
            _adapt_request_change(c, method, path, prefix, req_ctx)
            for c in raw_changes
        ]

    old_s = _normalize_schema(old_spec, old_schema, norm_cache=ctx.norm_cache)
    new_s = _normalize_schema(new_spec, new_schema, norm_cache=ctx.norm_cache)

    if not old_s and not new_s:
        return []

    if not old_s and new_s:
        # Old had no schema, new has required fields
        changes = []
        for req in new_s.get("required", []):
            field_path = f"{prefix}.{req}" if prefix else req
            changes.append(
                BreakingChange(
                    change_type=ChangeType.REQUIRED_REQUEST_FIELD_ADDED,
                    method=method,
                    path=path,
                    field_path=field_path,
                    old_value=None,
                    new_value="required",
                    summary=f"Required request field '{field_path}' was added{req_ctx}",
                )
            )
        return changes

    if old_s and not new_s:
        return []

    old_type = _get_schema_type(old_s)
    new_type = _get_schema_type(new_s)

    if old_type and new_type and old_type != new_type:
        field_path = prefix if prefix else None
        return [
            BreakingChange(
                change_type=ChangeType.REQUEST_FIELD_TYPE_CHANGED,
                method=method,
                path=path,
                field_path=field_path,
                old_value=str(old_type),
                new_value=str(new_type),
                summary=f"Request field '{field_path or 'body'}' type changed from '{old_type}' to '{new_type}'{req_ctx}",
            )
        ]

    if old_type == "array" or new_type == "array":
        array_prefix = f"{prefix}[]" if prefix else "[]"
        return _diff_request_schema(
            old_spec,
            new_spec,
            method,
            path,
            old_s.get("items", {}),
            new_s.get("items", {}),
            array_prefix,
            depth + 1,
            req_ctx,
            ctx=ctx,
        )

    changes: list[BreakingChange] = []
    old_props = old_s.get("properties", {})
    new_props = new_s.get("properties", {})
    old_req = set(old_s.get("required", []))
    new_req = set(new_s.get("required", []))

    removed_names = set(old_props.keys()) - set(new_props.keys())
    added_names = set(new_props.keys()) - set(old_props.keys())
    common_names = set(old_props.keys()) & set(new_props.keys())

    # Detect heuristic renames
    renames = _detect_field_renames(
        old_spec, new_spec, old_props, new_props, removed_names, added_names, ctx=ctx
    )
    renamed_old = {r[0] for r in renames}
    renamed_new = {r[1] for r in renames}

    for old_name, new_name in renames:
        f_path = f"{prefix}.{new_name}" if prefix else new_name
        old_f_path = f"{prefix}.{old_name}" if prefix else old_name
        changes.append(
            BreakingChange(
                change_type=ChangeType.REQUEST_FIELD_RENAMED,
                method=method,
                path=path,
                field_path=f_path,
                old_value=old_name,
                new_value=new_name,
                summary=f"Request field '{old_f_path}' was renamed to '{new_name}'{req_ctx}",
            )
        )
        changes.extend(
            _diff_request_schema(
                old_spec,
                new_spec,
                method,
                path,
                old_props[old_name],
                new_props[new_name],
                f_path,
                depth + 1,
                req_ctx,
                ctx=ctx,
            )
        )

    # Remaining removed properties
    for old_name in sorted(removed_names - renamed_old):
        f_path = f"{prefix}.{old_name}" if prefix else old_name
        old_sub = _normalize_schema(old_spec, old_props[old_name], norm_cache=ctx.norm_cache)
        changes.append(
            BreakingChange(
                change_type=ChangeType.REQUEST_FIELD_REMOVED,
                method=method,
                path=path,
                field_path=f_path,
                old_value=_get_schema_type(old_sub),
                new_value=None,
                summary=f"Request field '{f_path}' was removed{req_ctx}",
            )
        )

    # Remaining added properties (only breaking if required)
    for new_name in sorted(added_names - renamed_new):
        if new_name in new_req:
            f_path = f"{prefix}.{new_name}" if prefix else new_name
            changes.append(
                BreakingChange(
                    change_type=ChangeType.REQUIRED_REQUEST_FIELD_ADDED,
                    method=method,
                    path=path,
                    field_path=f_path,
                    old_value=None,
                    new_value="required",
                    summary=f"Required request field '{f_path}' was added{req_ctx}",
                )
            )

    # Common properties
    for prop in sorted(common_names):
        f_path = f"{prefix}.{prop}" if prefix else prop
        if prop not in old_req and prop in new_req:
            changes.append(
                BreakingChange(
                    change_type=ChangeType.REQUIRED_REQUEST_FIELD_ADDED,
                    method=method,
                    path=path,
                    field_path=f_path,
                    old_value="optional",
                    new_value="required",
                    summary=f"Request field '{f_path}' became required{req_ctx}",
                )
            )

        changes.extend(
            _diff_request_schema(
                old_spec,
                new_spec,
                method,
                path,
                old_props[prop],
                new_props[prop],
                f_path,
                depth + 1,
                req_ctx,
                ctx=ctx,
            )
        )

    return changes


def _diff_response_schema(
    old_spec: dict,
    new_spec: dict,
    method: str,
    path: str,
    status_code: str,
    old_schema: Any,
    new_schema: Any,
    prefix: str = "",
    depth: int = 0,
    ctx: DiffContext | None = None,
) -> list[BreakingChange]:
    """Recursively compare 2xx response schemas for removed or type-changed fields."""
    ctx = _ensure_context(old_spec, new_spec, ctx)

    if depth >= ctx.max_depth:
        return []

    # 1. Fast path: exact same $ref pointing to an unchanged schema
    if isinstance(old_schema, dict) and isinstance(new_schema, dict):
        old_ref_str = old_schema.get("$ref")
        new_ref_str = new_schema.get("$ref")
        if (
            old_ref_str
            and old_ref_str == new_ref_str
            and isinstance(old_ref_str, str)
            and old_ref_str.startswith("#/components/schemas/")
        ):
            ref_name = old_ref_str[len("#/components/schemas/"):].split("/")[0].replace("~1", "/").replace("~0", "~")
            if ref_name in ctx.unchanged_refs:
                return []

    # 2. Short-circuit if schemas are structurally identical and contain no changed refs
    if old_schema == new_schema and not _has_changed_ref(old_schema, ctx.changed_refs, ctx.has_changed_cache):
        return []

    # 3. Check memoization on $ref
    old_ref = old_schema.get("$ref") if isinstance(old_schema, dict) else None
    new_ref = new_schema.get("$ref") if isinstance(new_schema, dict) else None

    if old_ref and new_ref:
        key = (old_ref, new_ref, "response")
        if key in ctx.in_progress:
            return []
        if key in ctx.memo:
            return [
                _adapt_response_change(c, method, path, status_code, prefix)
                for c in ctx.memo[key]
            ]
        old_s_deref = _normalize_schema(ctx.old_spec, old_schema, norm_cache=ctx.norm_cache)
        new_s_deref = _normalize_schema(ctx.new_spec, new_schema, norm_cache=ctx.norm_cache)
        ctx.in_progress.add(key)
        try:
            raw_changes = _diff_response_schema(
                ctx.old_spec,
                ctx.new_spec,
                method="",
                path="",
                status_code="",
                old_schema=old_s_deref,
                new_schema=new_s_deref,
                prefix="",
                depth=0,
                ctx=ctx,
            )
        finally:
            ctx.in_progress.remove(key)
        ctx.memo[key] = raw_changes
        return [
            _adapt_response_change(c, method, path, status_code, prefix)
            for c in raw_changes
        ]

    old_s = _normalize_schema(old_spec, old_schema, norm_cache=ctx.norm_cache)
    new_s = _normalize_schema(new_spec, new_schema, norm_cache=ctx.norm_cache)

    if not old_s or not new_s:
        return []

    old_type = _get_schema_type(old_s)
    new_type = _get_schema_type(new_s)

    if old_type and new_type and old_type != new_type:
        field_path = prefix if prefix else None
        return [
            BreakingChange(
                change_type=ChangeType.RESPONSE_FIELD_TYPE_CHANGED,
                method=method,
                path=path,
                field_path=field_path,
                old_value=str(old_type),
                new_value=str(new_type),
                summary=f"Response field '{field_path or 'body'}' type changed from '{old_type}' to '{new_type}' in {status_code} response",
            )
        ]

    if old_type == "array" or new_type == "array":
        array_prefix = f"{prefix}[]" if prefix else "[]"
        return _diff_response_schema(
            old_spec,
            new_spec,
            method,
            path,
            status_code,
            old_s.get("items", {}),
            new_s.get("items", {}),
            array_prefix,
            depth + 1,
            ctx=ctx,
        )

    changes: list[BreakingChange] = []
    old_props = old_s.get("properties", {})
    new_props = new_s.get("properties", {})

    removed_names = set(old_props.keys()) - set(new_props.keys())
    added_names = set(new_props.keys()) - set(old_props.keys())
    common_names = set(old_props.keys()) & set(new_props.keys())

    # Detect heuristic renames in response schema
    renames = _detect_field_renames(
        old_spec, new_spec, old_props, new_props, removed_names, added_names, ctx=ctx
    )
    renamed_old = {r[0] for r in renames}
    renamed_new = {r[1] for r in renames}

    avail_summary = ""
    if new_props and (renames or (removed_names - renamed_old)):
        fields_str = ", ".join(
            f"{k}: {_normalize_schema(new_spec, v, norm_cache=ctx.norm_cache).get('type', 'any') if isinstance(v, dict) else 'any'}"
            for k, v in sorted(new_props.items())
        )
        avail_summary = f" [available response fields: {{{fields_str}}}]"

    for old_name, new_name in renames:
        f_path = f"{prefix}.{new_name}" if prefix else new_name
        old_f_path = f"{prefix}.{old_name}" if prefix else old_name
        changes.append(
            BreakingChange(
                change_type=ChangeType.RESPONSE_FIELD_RENAMED,
                method=method,
                path=path,
                field_path=f_path,
                old_value=old_name,
                new_value=new_name,
                summary=f"Response field '{old_f_path}' was renamed to '{new_name}' in {status_code} response{avail_summary}",
            )
        )
        changes.extend(
            _diff_response_schema(
                old_spec,
                new_spec,
                method,
                path,
                status_code,
                old_props[old_name],
                new_props[new_name],
                f_path,
                depth + 1,
                ctx=ctx,
            )
        )

    # Remaining removed response properties
    for old_name in sorted(removed_names - renamed_old):
        f_path = f"{prefix}.{old_name}" if prefix else old_name
        old_sub = _normalize_schema(old_spec, old_props[old_name], norm_cache=ctx.norm_cache)
        changes.append(
            BreakingChange(
                change_type=ChangeType.RESPONSE_FIELD_REMOVED,
                method=method,
                path=path,
                field_path=f_path,
                old_value=_get_schema_type(old_sub),
                new_value=None,
                summary=f"Response field '{f_path}' was removed from {status_code} response{avail_summary}",
            )
        )

    # Common properties
    for prop in sorted(common_names):
        f_path = f"{prefix}.{prop}" if prefix else prop
        changes.extend(
            _diff_response_schema(
                old_spec,
                new_spec,
                method,
                path,
                status_code,
                old_props[prop],
                new_props[prop],
                f_path,
                depth + 1,
                ctx=ctx,
            )
        )

    return changes


def _collect_referenced_component_schemas(spec: dict, root: Any) -> set[str]:
    """Find all component schema names referenced directly or transitively under root."""
    found_schemas: set[str] = set()
    visited_refs: set[str] = set()
    components = spec.get("components", {})
    if not isinstance(components, dict):
        components = {}

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "$ref" and isinstance(v, str) and v.startswith("#/components/"):
                    if v in visited_refs:
                        continue
                    visited_refs.add(v)
                    parts = v[len("#/components/"):].split("/")
                    category = parts[0].replace("~1", "/").replace("~0", "~")
                    name = parts[1].replace("~1", "/").replace("~0", "~") if len(parts) > 1 else ""
                    if category == "schemas" and name:
                        found_schemas.add(name)
                    entity = components.get(category, {})
                    if isinstance(entity, dict) and name in entity:
                        _walk(entity[name])
                else:
                    _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    _walk(root)
    return found_schemas


def _diff_component_schema(
    old_spec: dict,
    new_spec: dict,
    schema_name: str,
    old_schema: Any,
    new_schema: Any,
    prefix: str = "",
    depth: int = 0,
    ctx: DiffContext | None = None,
) -> list[BreakingChange]:
    """Recursively compare standalone component schemas for breaking changes."""
    ctx = _ensure_context(old_spec, new_spec, ctx)

    if depth >= ctx.max_depth:
        return []

    # 1. Fast path: exact same $ref pointing to an unchanged schema
    if isinstance(old_schema, dict) and isinstance(new_schema, dict):
        old_ref_str = old_schema.get("$ref")
        new_ref_str = new_schema.get("$ref")
        if (
            old_ref_str
            and old_ref_str == new_ref_str
            and isinstance(old_ref_str, str)
            and old_ref_str.startswith("#/components/schemas/")
        ):
            ref_name = old_ref_str[len("#/components/schemas/"):].split("/")[0].replace("~1", "/").replace("~0", "~")
            if ref_name in ctx.unchanged_refs:
                return []

    # 2. Short-circuit if schemas are structurally identical and contain no changed refs
    if old_schema == new_schema and not _has_changed_ref(old_schema, ctx.changed_refs, ctx.has_changed_cache):
        return []

    # 3. Check memoization on $ref
    old_ref = old_schema.get("$ref") if isinstance(old_schema, dict) else None
    new_ref = new_schema.get("$ref") if isinstance(new_schema, dict) else None

    if old_ref and new_ref:
        key = (old_ref, new_ref, "schema")
        if key in ctx.in_progress:
            return []
        if key in ctx.memo:
            return [
                _adapt_schema_change(c, schema_name, prefix)
                for c in ctx.memo[key]
            ]
        old_s_deref = _normalize_schema(ctx.old_spec, old_schema, norm_cache=ctx.norm_cache)
        new_s_deref = _normalize_schema(ctx.new_spec, new_schema, norm_cache=ctx.norm_cache)
        ctx.in_progress.add(key)
        try:
            raw_changes = _diff_component_schema(
                ctx.old_spec,
                ctx.new_spec,
                schema_name=schema_name,
                old_schema=old_s_deref,
                new_schema=new_s_deref,
                prefix="",
                depth=depth + 1,
                ctx=ctx,
            )
        finally:
            ctx.in_progress.remove(key)
        ctx.memo[key] = raw_changes
        return [
            _adapt_schema_change(c, schema_name, prefix)
            for c in raw_changes
        ]

    old_s = _normalize_schema(old_spec, old_schema, norm_cache=ctx.norm_cache)
    new_s = _normalize_schema(new_spec, new_schema, norm_cache=ctx.norm_cache)

    if not old_s or not new_s:
        return []

    old_type = _get_schema_type(old_s)
    new_type = _get_schema_type(new_s)

    if old_type and new_type and old_type != new_type:
        field_path = prefix if prefix else None
        summary = (
            f"Schema field '{field_path}' type changed from '{old_type}' to '{new_type}' in '{schema_name}'"
            if field_path
            else f"Schema '{schema_name}' type changed from '{old_type}' to '{new_type}'"
        )
        return [
            BreakingChange(
                change_type=ChangeType.SCHEMA_FIELD_TYPE_CHANGED,
                method="SCHEMA",
                path=f"components.schemas.{schema_name}",
                field_path=field_path,
                old_value=str(old_type),
                new_value=str(new_type),
                summary=summary,
            )
        ]

    if old_type == "array" or new_type == "array":
        array_prefix = f"{prefix}[]" if prefix else "[]"
        return _diff_component_schema(
            old_spec,
            new_spec,
            schema_name,
            old_s.get("items", {}),
            new_s.get("items", {}),
            array_prefix,
            depth + 1,
            ctx=ctx,
        )

    changes: list[BreakingChange] = []
    old_props = old_s.get("properties", {}) if isinstance(old_s.get("properties"), dict) else {}
    new_props = new_s.get("properties", {}) if isinstance(new_s.get("properties"), dict) else {}
    old_req = set(old_s.get("required", [])) if isinstance(old_s.get("required"), list) else set()
    new_req = set(new_s.get("required", [])) if isinstance(new_s.get("required"), list) else set()

    removed_names = set(old_props.keys()) - set(new_props.keys())
    added_names = set(new_props.keys()) - set(old_props.keys())
    common_names = set(old_props.keys()) & set(new_props.keys())

    # Removed properties
    for old_name in sorted(removed_names):
        f_path = f"{prefix}.{old_name}" if prefix else old_name
        old_sub = _normalize_schema(old_spec, old_props[old_name], norm_cache=ctx.norm_cache)
        changes.append(
            BreakingChange(
                change_type=ChangeType.SCHEMA_FIELD_REMOVED,
                method="SCHEMA",
                path=f"components.schemas.{schema_name}",
                field_path=f_path,
                old_value=_get_schema_type(old_sub),
                new_value=None,
                summary=f"Schema field '{f_path}' was removed from '{schema_name}'",
            )
        )

    # Added properties (only breaking if required)
    for new_name in sorted(added_names):
        if new_name in new_req:
            f_path = f"{prefix}.{new_name}" if prefix else new_name
            changes.append(
                BreakingChange(
                    change_type=ChangeType.SCHEMA_REQUIRED_FIELD_ADDED,
                    method="SCHEMA",
                    path=f"components.schemas.{schema_name}",
                    field_path=f_path,
                    old_value=None,
                    new_value="required",
                    summary=f"Required schema field '{f_path}' was added to '{schema_name}'",
                )
            )

    # Common properties
    for prop in sorted(common_names):
        f_path = f"{prefix}.{prop}" if prefix else prop
        if prop not in old_req and prop in new_req:
            changes.append(
                BreakingChange(
                    change_type=ChangeType.SCHEMA_REQUIRED_FIELD_ADDED,
                    method="SCHEMA",
                    path=f"components.schemas.{schema_name}",
                    field_path=f_path,
                    old_value="optional",
                    new_value="required",
                    summary=f"Schema field '{f_path}' became required in '{schema_name}'",
                )
            )

        changes.extend(
            _diff_component_schema(
                old_spec,
                new_spec,
                schema_name,
                old_props[prop],
                new_props[prop],
                f_path,
                depth + 1,
                ctx=ctx,
            )
        )

    return changes


def diff_openapi_specs(
    old_spec: dict | str | Path,
    new_spec: dict | str | Path,
) -> list[BreakingChange]:
    """Compare old and new OpenAPI 3.x specifications and return all detected breaking changes."""
    old = load_spec(old_spec)
    new = load_spec(new_spec)

    old_components = old.get("components", {}) if isinstance(old.get("components"), dict) else {}
    new_components = new.get("components", {}) if isinstance(new.get("components"), dict) else {}

    unchanged_refs, changed_refs = _compute_unchanged_schemas(old_components, new_components)
    ctx = DiffContext(old, new, unchanged_refs, changed_refs, max_depth=8)

    old_paths = old.get("paths", {}) or {}
    new_paths = new.get("paths", {}) or {}
    added_paths = [p for p in new_paths if p not in old_paths and isinstance(new_paths[p], dict)]

    changes: list[BreakingChange] = []

    for path, old_path_item in old_paths.items():
        if not isinstance(old_path_item, dict):
            continue

        if path not in new_paths:
            # Entire path removed or moved
            for method in HTTP_METHODS:
                if method in old_path_item:
                    old_op = old_path_item[method] or {}
                    matched_new_path = None

                    # Try matching operationId in added paths
                    if isinstance(old_op, dict) and "operationId" in old_op:
                        for ap in added_paths:
                            target_op = new_paths[ap].get(method)
                            if isinstance(target_op, dict) and target_op.get("operationId") == old_op.get("operationId"):
                                matched_new_path = ap
                                break

                    # If only 1 added path has this method, correlate as moved endpoint
                    if not matched_new_path:
                        candidates = [ap for ap in added_paths if method in new_paths[ap]]
                        if len(candidates) == 1:
                            matched_new_path = candidates[0]
                        elif len(candidates) > 1:
                            best = max(candidates, key=lambda c: difflib.SequenceMatcher(None, path, c).ratio())
                            if difflib.SequenceMatcher(None, path, best).ratio() > 0.4:
                                matched_new_path = best

                    if matched_new_path:
                        new_op = new_paths[matched_new_path].get(method, {}) or {}
                        new_responses = new_op.get("responses", {}) or {}

                        # Extract target 2xx response property map
                        resp_fields_map: dict[str, str] = {}
                        for c_key, r_obj in new_responses.items():
                            c_s = str(c_key)
                            if c_s in ("200", "201") or c_s.startswith("2"):
                                r_schema = _extract_media_schema(new, r_obj)
                                r_norm = _normalize_schema(new, r_schema, norm_cache=ctx.norm_cache)
                                for pk, pv in r_norm.get("properties", {}).items():
                                    pv_norm = _normalize_schema(new, pv, norm_cache=ctx.norm_cache) if isinstance(pv, dict) else {}
                                    resp_fields_map[pk] = pv_norm.get("type", "any")

                        resp_ctx = ""
                        if resp_fields_map:
                            fields_str = ", ".join(f"{k}: {v}" for k, v in sorted(resp_fields_map.items()))
                            resp_ctx = f" [target 2xx response fields: {{{fields_str}}}]"

                        # Extract target request property summary
                        new_req_schema = _extract_media_schema(new, new_op.get("requestBody"))
                        req_summary = _summarize_schema_properties(new, new_req_schema)
                        req_ctx = f" [target request fields: {req_summary}]" if (req_summary and req_summary != "any") else ""

                        changes.append(
                            BreakingChange(
                                change_type=ChangeType.ENDPOINT_REMOVED,
                                method=method.upper(),
                                path=path,
                                old_value=path,
                                new_value=matched_new_path,
                                summary=f"Endpoint {method.upper()} {path} was moved to {method.upper()} {matched_new_path}{resp_ctx}{req_ctx}",
                            )
                        )

                        # Compare parameters
                        old_params = _collect_parameters(old, old_path_item, old_op)
                        new_params = _collect_parameters(new, new_paths[matched_new_path], new_op)
                        changes.extend(_diff_parameters(method.upper(), path, old_params, new_params))

                        # Compare requestBody
                        old_req_schema = _extract_media_schema(old, old_op.get("requestBody"))
                        new_req_schema = _extract_media_schema(new, new_op.get("requestBody"))
                        changes.extend(
                            _diff_request_schema(old, new, method.upper(), path, old_req_schema, new_req_schema, ctx=ctx)
                        )

                        # Compare 2xx response schemas
                        old_responses = old_op.get("responses", {}) or {}
                        new_responses = new_op.get("responses", {}) or {}
                        new_resp_keys = {str(k): k for k in new_responses.keys()}

                        for code_key, old_resp_obj in old_responses.items():
                            code_str = str(code_key)
                            if (code_str in ("200", "201") or code_str.startswith("2")) and code_str in new_resp_keys:
                                new_resp_obj = new_responses[new_resp_keys[code_str]]
                                old_resp_schema = _extract_media_schema(old, old_resp_obj)
                                new_resp_schema = _extract_media_schema(new, new_resp_obj)
                                changes.extend(
                                    _diff_response_schema(
                                        old,
                                        new,
                                        method.upper(),
                                        path,
                                        code_str,
                                        old_resp_schema,
                                        new_resp_schema,
                                        ctx=ctx,
                                    )
                                )
                    else:
                        changes.append(
                            BreakingChange(
                                change_type=ChangeType.ENDPOINT_REMOVED,
                                method=method.upper(),
                                path=path,
                                summary=f"Endpoint {method.upper()} {path} was removed",
                            )
                        )
            continue

        new_path_item = new_paths[path]
        if not isinstance(new_path_item, dict):
            new_path_item = {}

        old_active_methods = [m for m in HTTP_METHODS if m in old_path_item]
        new_active_methods = [m for m in HTTP_METHODS if m in new_path_item]

        for method in HTTP_METHODS:
            old_has = method in old_path_item
            new_has = method in new_path_item

            if old_has and not new_has:
                # Check if this method was changed/swapped to a newly introduced method
                added_methods = [m for m in new_active_methods if m not in old_active_methods]
                matched_new_method = None

                old_op = old_path_item[method]
                if isinstance(old_op, dict) and "operationId" in old_op:
                    for added_m in added_methods:
                        new_op = new_path_item[added_m]
                        if isinstance(new_op, dict) and new_op.get("operationId") == old_op.get("operationId"):
                            matched_new_method = added_m
                            break

                if not matched_new_method and len(old_active_methods) == 1 and len(added_methods) == 1:
                    matched_new_method = added_methods[0]

                if matched_new_method:
                    changes.append(
                        BreakingChange(
                            change_type=ChangeType.ENDPOINT_METHOD_CHANGED,
                            method=method.upper(),
                            path=path,
                            old_value=method.upper(),
                            new_value=matched_new_method.upper(),
                            summary=f"Endpoint {path} method changed from {method.upper()} to {matched_new_method.upper()}",
                        )
                    )
                else:
                    changes.append(
                        BreakingChange(
                            change_type=ChangeType.ENDPOINT_REMOVED,
                            method=method.upper(),
                            path=path,
                            summary=f"Endpoint {method.upper()} {path} was removed",
                        )
                    )
            elif old_has and new_has:
                old_op = old_path_item[method] or {}
                new_op = new_path_item[method] or {}

                # 1. Compare parameters
                old_params = _collect_parameters(old, old_path_item, old_op)
                new_params = _collect_parameters(new, new_path_item, new_op)
                changes.extend(_diff_parameters(method.upper(), path, old_params, new_params))

                # 2. Compare requestBody
                old_req_schema = _extract_media_schema(old, old_op.get("requestBody"))
                new_req_schema = _extract_media_schema(new, new_op.get("requestBody"))
                changes.extend(
                    _diff_request_schema(old, new, method.upper(), path, old_req_schema, new_req_schema, ctx=ctx)
                )

                # 3. Compare 2xx response schemas
                old_responses = old_op.get("responses", {}) or {}
                new_responses = new_op.get("responses", {}) or {}
                new_resp_keys = {str(k): k for k in new_responses.keys()}

                for code_key, old_resp_obj in old_responses.items():
                    code_str = str(code_key)
                    if (code_str in ("200", "201") or code_str.startswith("2")) and code_str in new_resp_keys:
                        new_resp_obj = new_responses[new_resp_keys[code_str]]
                        old_resp_schema = _extract_media_schema(old, old_resp_obj)
                        new_resp_schema = _extract_media_schema(new, new_resp_obj)
                        changes.extend(
                            _diff_response_schema(
                                old,
                                new,
                                method.upper(),
                                path,
                                code_str,
                                old_resp_schema,
                                new_resp_schema,
                                ctx=ctx,
                            )
                        )

    # Collect all component schemas referenced via paths to avoid duplicating REST endpoint changes
    traversed_schemas = (
        _collect_referenced_component_schemas(old, old_paths)
        | _collect_referenced_component_schemas(new, new_paths)
    )

    old_components = old.get("components", {}) or {}
    new_components = new.get("components", {}) or {}
    old_schemas = old_components.get("schemas", {}) if isinstance(old_components, dict) else {}
    new_schemas = new_components.get("schemas", {}) if isinstance(new_components, dict) else {}
    if not isinstance(old_schemas, dict):
        old_schemas = {}
    if not isinstance(new_schemas, dict):
        new_schemas = {}

    common_schemas = sorted(set(old_schemas.keys()) & set(new_schemas.keys()))
    for schema_name in common_schemas:
        if schema_name not in traversed_schemas:
            if schema_name in ctx.unchanged_refs:
                continue
            schema_changes = _diff_component_schema(
                old,
                new,
                schema_name,
                old_schemas[schema_name],
                new_schemas[schema_name],
                ctx=ctx,
            )
            changes.extend(schema_changes)

    # Sort deterministically
    return sorted(
        changes,
        key=lambda c: (c.path, c.method, c.change_type.value, c.field_path or ""),
    )
