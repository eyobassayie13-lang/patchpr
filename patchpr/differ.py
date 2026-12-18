"""Deterministic OpenAPI 3.0/3.1 breaking change differ."""

from collections import defaultdict
import difflib
import hashlib
import json
import re
from datetime import date
from pathlib import Path
from typing import Any
import yaml

from patchpr.models import BreakingChange, ChangeType

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
_UPPER_CONSTRAINTS = ("maxLength", "maximum", "exclusiveMaximum", "maxItems")
_LOWER_CONSTRAINTS = ("minLength", "minimum", "exclusiveMinimum", "minItems")
_SCHEMA_META_KEYS = frozenset({"description", "title", "example", "examples", "deprecated", "readOnly", "writeOnly"})


def _val_key(val: Any) -> str:
    """Stable canonical key for comparing OpenAPI enum/const values without bool/int conflation."""
    return json.dumps(val, sort_keys=True, default=str)


def _direct_external_ref(schema: Any) -> str | None:
    """Return an external $ref string (not starting with '#/') if directly present on schema."""
    if isinstance(schema, dict):
        ref = schema.get("$ref")
        if isinstance(ref, str) and not ref.startswith("#/"):
            return ref
    return None


def _has_external_ref(obj: Any, seen: set[int] | None = None) -> bool:
    """Recursively check whether obj contains any external $ref (not starting with '#/')."""
    if seen is None:
        seen = set()
    if isinstance(obj, dict):
        obj_id = id(obj)
        if obj_id in seen:
            return False
        seen.add(obj_id)
        ref = obj.get("$ref")
        if isinstance(ref, str) and not ref.startswith("#/"):
            return True
        return any(_has_external_ref(v, seen) for k, v in obj.items() if k != "$ref")
    if isinstance(obj, list):
        obj_id = id(obj)
        if obj_id in seen:
            return False
        seen.add(obj_id)
        return any(_has_external_ref(item, seen) for item in obj)
    return False


def compute_spec_sha256(raw_text: str) -> str:
    """Compute SHA-256 hex digest of raw OpenAPI specification text."""
    return hashlib.sha256(raw_text.encode("utf-8")).hexdigest()


def parse_spec_text(text: str) -> Any:
    """Parses spec text as JSON when it looks like JSON, else YAML.

    JSON goes first: valid JSON with surrogate-pair escapes (an emoji such as \\ud83d\\udc4d)
    is rejected by the YAML loader. Raises yaml.YAMLError when neither parser accepts the text.
    """
    if text.lstrip().startswith("{"):
        try:
            return json.loads(text)
        except ValueError:
            pass  # e.g. a YAML flow mapping: let the YAML loader decide
    return yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))


def load_spec_with_sha256(
    source: dict | str | Path, *, allow_local_files: bool = True
) -> tuple[dict, str]:
    """Load an OpenAPI spec and return (parsed_dict, sha256_hex)."""
    if isinstance(source, dict):
        canonical = json.dumps(source, sort_keys=True, separators=(",", ":"), default=str)
        return source, compute_spec_sha256(canonical)
    if isinstance(source, Path):
        if not allow_local_files:
            raise ValueError("Local spec files are not allowed")
        raw_text = source.read_text(encoding="utf-8")
        return parse_spec_text(raw_text) or {}, compute_spec_sha256(raw_text)
    if isinstance(source, str):
        if allow_local_files and "\n" not in source and len(source) < 4096:
            path = Path(source)
            if path.is_file():
                raw_text = path.read_text(encoding="utf-8")
                return parse_spec_text(raw_text) or {}, compute_spec_sha256(raw_text)
        loaded = parse_spec_text(source)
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


def _resolve_local_ref_only(spec: dict, schema: Any, visited: set[str] | None = None) -> Any:
    """Resolves local '#/' $ref chains while preserving outer composition keys like oneOf/anyOf."""
    if not isinstance(schema, dict) or "$ref" not in schema:
        return schema
    ref = schema["$ref"]
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return schema
    if visited is None:
        visited = set()
    if ref in visited:
        return {k: v for k, v in schema.items() if k != "$ref"}
    parts = ref[2:].split("/")
    current: Any = spec
    for part in parts:
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return schema
    resolved = _resolve_local_ref_only(spec, current, visited | {ref})
    if isinstance(resolved, dict):
        return {**resolved, **{k: v for k, v in schema.items() if k != "$ref"}}
    return resolved


def _is_null_branch(spec: dict, branch: Any) -> bool:
    """Return True if a union branch represents only OpenAPI null."""
    res = _resolve_local_ref_only(spec, branch)
    return isinstance(res, dict) and res.get("type") == "null"


def _sunset_passed(obj: Any) -> bool:
    """`deprecated: true` with an `x-sunset` date already reached: an announced, sanctioned removal."""
    if not isinstance(obj, dict) or obj.get("deprecated") is not True:
        return False
    try:
        # RFC 3339 / ISO date or date-time (YAML may already give a date); compared by calendar day.
        return date.fromisoformat(str(obj.get("x-sunset"))[:10]) <= date.today()
    except ValueError:
        return False


def _server_fills(spec: dict, schema: Any, ctx: "DiffContext") -> bool:
    """A required request property clients need not send: readOnly (server-set) or with a default."""
    s = _normalize_schema(spec, schema, norm_cache=ctx.norm_cache)
    return s.get("readOnly") is True or "default" in s


def _is_nullable(spec: dict, schema: Any) -> bool:
    """OpenAPI 3.0 `nullable: true`, a 3.1 `type` list with "null", or a null anyOf/oneOf branch."""
    s = _resolve_ref(spec, schema)
    if not isinstance(s, dict):
        return False
    if s.get("nullable") is True or (isinstance(s.get("type"), list) and "null" in s["type"]):
        return True
    return any(
        _is_null_branch(spec, b) for key in ("anyOf", "oneOf") if isinstance(s.get(key), list) for b in s[key]
    )


def _branch_identity(spec: dict, branch: Any, visited: set[str] | None = None) -> Any:
    """Canonical comparable key for a union branch (supports local $ref and inline schemas)."""
    if isinstance(branch, dict):
        ref = branch.get("$ref")
        if isinstance(ref, str):
            if not ref.startswith("#/"):
                return ("ext_ref", ref)
            return ("ref", ref.split("/")[-1].replace("~1", "/").replace("~0", "~"))
    res = _resolve_local_ref_only(spec, branch, visited)
    if not isinstance(res, dict):
        return res
    cleaned: dict[str, Any] = {}
    for k in sorted(res.keys()):
        if k in _SCHEMA_META_KEYS:
            continue
        v = res[k]
        if k == "properties" and isinstance(v, dict):
            cleaned[k] = {pk: _branch_identity(spec, pv, visited) for pk, pv in sorted(v.items())}
        elif k == "items":
            cleaned[k] = _branch_identity(spec, v, visited)
        elif k in ("oneOf", "anyOf", "allOf") and isinstance(v, list):
            cleaned[k] = [_branch_identity(spec, item, visited) for item in v]
        elif k == "required" and isinstance(v, list):
            cleaned[k] = sorted(v)
        else:
            cleaned[k] = v
    return ("schema", json.dumps(cleaned, sort_keys=True, default=str))


def _check_unsupported_or_ambiguous(
    old_spec: dict,
    new_spec: dict,
    old_schema: Any,
    new_schema: Any,
    *,
    method: str,
    path: str,
    field_path: str | None,
    req_ctx: str = "",
) -> list[BreakingChange]:
    """Detect external $ref pointers and narrowed multi-branch oneOf/anyOf unions."""
    old_res = _resolve_local_ref_only(old_spec, old_schema)
    new_res = _resolve_local_ref_only(new_spec, new_schema)

    old_ext = _direct_external_ref(old_schema) or _direct_external_ref(old_res)
    new_ext = _direct_external_ref(new_schema) or _direct_external_ref(new_res)
    if old_ext or new_ext:
        ref_label = new_ext or old_ext
        target_label = f"'{field_path}'" if field_path else (path or "schema")
        return [
            BreakingChange(
                change_type=ChangeType.UNSUPPORTED_OR_AMBIGUOUS_CHANGE,
                method=method,
                path=path,
                field_path=field_path,
                old_value=old_ext,
                new_value=new_ext,
                summary=f"External $ref '{ref_label}' in {target_label} requires manual review{req_ctx}",
                requires_review=True,
            )
        ]

    if not isinstance(old_res, dict):
        return []

    for union_key in ("oneOf", "anyOf"):
        old_raw_branches = old_res.get(union_key)
        if not isinstance(old_raw_branches, list):
            continue
        old_branches = [b for b in old_raw_branches if not _is_null_branch(old_spec, b)]
        if len(old_branches) < 2:
            continue

        # Check for external refs inside any branch first
        for b in old_branches:
            b_ext = _direct_external_ref(b)
            if b_ext:
                target_label = f"'{field_path}'" if field_path else (path or "schema")
                return [
                    BreakingChange(
                        change_type=ChangeType.UNSUPPORTED_OR_AMBIGUOUS_CHANGE,
                        method=method,
                        path=path,
                        field_path=field_path,
                        old_value=b_ext,
                        new_value=None,
                        summary=f"External $ref '{b_ext}' in {union_key} of {target_label} requires manual review{req_ctx}",
                        requires_review=True,
                    )
                ]

        if isinstance(new_res, dict) and isinstance(new_res.get(union_key), list):
            new_branches = [b for b in new_res[union_key] if not _is_null_branch(new_spec, b)]
        elif isinstance(new_res, dict):
            other_key = "anyOf" if union_key == "oneOf" else "oneOf"
            if isinstance(new_res.get(other_key), list):
                new_branches = [b for b in new_res[other_key] if not _is_null_branch(new_spec, b)]
            elif new_res and not _is_null_branch(new_spec, new_res):
                new_branches = [new_res]
            else:
                new_branches = []
        else:
            new_branches = []

        for b in new_branches:
            b_ext = _direct_external_ref(b)
            if b_ext:
                target_label = f"'{field_path}'" if field_path else (path or "schema")
                return [
                    BreakingChange(
                        change_type=ChangeType.UNSUPPORTED_OR_AMBIGUOUS_CHANGE,
                        method=method,
                        path=path,
                        field_path=field_path,
                        old_value=None,
                        new_value=b_ext,
                        summary=f"External $ref '{b_ext}' in {union_key} of {target_label} requires manual review{req_ctx}",
                        requires_review=True,
                    )
                ]

        old_ids = [_branch_identity(old_spec, b) for b in old_branches]
        new_ids = {_branch_identity(new_spec, b) for b in new_branches}
        removed_branches = [oid for oid in old_ids if oid not in new_ids]
        if removed_branches or len(new_branches) < len(old_branches):
            target_label = f"'{field_path}'" if field_path else (path or "schema")
            return [
                BreakingChange(
                    change_type=ChangeType.UNSUPPORTED_OR_AMBIGUOUS_CHANGE,
                    method=method,
                    path=path,
                    field_path=field_path,
                    old_value=f"{union_key}({len(old_branches)} branches)",
                    new_value=f"{len(new_branches)} branch(es)",
                    summary=(
                        f"{union_key} composition on {target_label} narrowed from "
                        f"{len(old_branches)} to {len(new_branches)} non-null variant(s) "
                        f"and requires manual review{req_ctx}"
                    ),
                    requires_review=True,
                )
            ]

    return []


def _check_enum_removal(
    old_s: dict,
    new_s: dict,
    *,
    method: str,
    path: str,
    field_path: str | None,
    target_label: str,
    req_ctx: str = "",
) -> list[BreakingChange]:
    """Detect removed allowed enum values (excluding single-value enum -> matching const)."""
    old_enum = old_s.get("enum")
    if not isinstance(old_enum, list) or not old_enum:
        return []

    if "enum" in new_s and isinstance(new_s["enum"], list):
        new_enum = new_s["enum"]
        new_keys = {_val_key(v) for v in new_enum}
        removed = [v for v in old_enum if _val_key(v) not in new_keys]
        if removed:
            removed_str = ", ".join(map(str, removed))
            allowed_str = ", ".join(map(str, new_enum))
            return [
                BreakingChange(
                    change_type=ChangeType.ENUM_VALUE_REMOVED,
                    method=method,
                    path=path,
                    field_path=field_path,
                    old_value=removed_str,
                    new_value=allowed_str or None,
                    summary=f"Enum value(s) [{removed_str}] removed from {target_label}{req_ctx}",
                )
            ]
    elif "const" in new_s:
        new_const = new_s["const"]
        if len(old_enum) == 1 and _val_key(old_enum[0]) == _val_key(new_const):
            return []
        removed = [v for v in old_enum if _val_key(v) != _val_key(new_const)]
        if removed:
            removed_str = ", ".join(map(str, removed))
            return [
                BreakingChange(
                    change_type=ChangeType.ENUM_VALUE_REMOVED,
                    method=method,
                    path=path,
                    field_path=field_path,
                    old_value=removed_str,
                    new_value=str(new_const),
                    summary=f"Enum value(s) [{removed_str}] removed from {target_label} (narrowed to const '{new_const}'){req_ctx}",
                )
            ]
    return []


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _check_constraints_tightened(
    old_s: dict,
    new_s: dict,
    *,
    method: str,
    path: str,
    field_path: str | None,
    target_label: str,
    req_ctx: str = "",
) -> list[BreakingChange]:
    """Detect tightened numeric, length, item, or regex pattern validation constraints."""
    old_parts: list[str] = []
    new_parts: list[str] = []
    descs: list[str] = []

    for key in _UPPER_CONSTRAINTS:
        old_v = old_s.get(key)
        new_v = new_s.get(key)
        if _is_number(new_v):
            if _is_number(old_v) and new_v < old_v:
                old_parts.append(f"{key}={old_v}")
                new_parts.append(f"{key}={new_v}")
                descs.append(f"{key} decreased {old_v} -> {new_v}")
            elif old_v is None:
                old_parts.append(f"{key}=unbounded")
                new_parts.append(f"{key}={new_v}")
                descs.append(f"{key}={new_v} added")
        elif key == "exclusiveMaximum" and new_v is True and old_v is not True:
            old_parts.append("exclusiveMaximum=false")
            new_parts.append("exclusiveMaximum=true")
            descs.append("exclusiveMaximum enabled")

    for key in _LOWER_CONSTRAINTS:
        old_v = old_s.get(key)
        new_v = new_s.get(key)
        if _is_number(new_v):
            if _is_number(old_v) and new_v > old_v:
                old_parts.append(f"{key}={old_v}")
                new_parts.append(f"{key}={new_v}")
                descs.append(f"{key} increased {old_v} -> {new_v}")
            elif old_v is None:
                old_parts.append(f"{key}=unbounded")
                new_parts.append(f"{key}={new_v}")
                descs.append(f"{key}={new_v} added")
        elif key == "exclusiveMinimum" and new_v is True and old_v is not True:
            old_parts.append("exclusiveMinimum=false")
            new_parts.append("exclusiveMinimum=true")
            descs.append("exclusiveMinimum enabled")

    old_pattern = old_s.get("pattern")
    new_pattern = new_s.get("pattern")
    if isinstance(new_pattern, str) and old_pattern != new_pattern:
        if old_pattern is None:
            old_parts.append("pattern=none")
            new_parts.append(f"pattern={new_pattern}")
            descs.append(f"pattern '{new_pattern}' added")
        else:
            old_parts.append(f"pattern={old_pattern}")
            new_parts.append(f"pattern={new_pattern}")
            descs.append(f"pattern changed '{old_pattern}' -> '{new_pattern}'")

    if not descs:
        return []

    return [
        BreakingChange(
            change_type=ChangeType.CONSTRAINT_TIGHTENED,
            method=method,
            path=path,
            field_path=field_path,
            old_value="; ".join(old_parts),
            new_value="; ".join(new_parts),
            summary=f"Constraint(s) tightened on {target_label}: {'; '.join(descs)}{req_ctx}",
        )
    ]


def _diff_parameters(
    old_spec: dict,
    new_spec: dict,
    method: str,
    path: str,
    old_params: list[dict],
    new_params: list[dict],
    ctx: "DiffContext | None" = None,
) -> list[BreakingChange]:
    """Compare query, path, and header parameters for removals, requiredness, type, enum, and constraints."""
    changes: list[BreakingChange] = []
    old_map = {(p["name"], p.get("in", "query")): p for p in old_params}
    new_map = {(p["name"], p.get("in", "query")): p for p in new_params}
    norm_cache = getattr(ctx, "norm_cache", None) if ctx else None

    for (name, loc), old_p in old_map.items():
        if loc in ("query", "path", "header") and (name, loc) not in new_map and not _sunset_passed(old_p):
            changes.append(
                BreakingChange(
                    change_type=ChangeType.PARAMETER_REMOVED,
                    method=method,
                    path=path,
                    field_path=name,
                    old_value=loc,
                    new_value=None,
                    summary=f"{loc.capitalize()} parameter '{name}' was removed",
                )
            )

    for (name, loc), new_p in new_map.items():
        is_required = bool(new_p.get("required", False) or loc == "path")

        if (name, loc) not in old_map:
            if is_required:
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
            continue

        old_p = old_map[(name, loc)]
        old_required = bool(old_p.get("required", False) or loc == "path")
        if is_required and not old_required:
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

        if loc not in ("query", "path", "header"):
            continue

        old_p_schema = old_p.get("schema", {})
        new_p_schema = new_p.get("schema", {})

        ambig = _check_unsupported_or_ambiguous(
            old_spec,
            new_spec,
            old_p_schema,
            new_p_schema,
            method=method,
            path=path,
            field_path=name,
        )
        if ambig:
            changes.extend(ambig)
            continue

        old_s = _normalize_schema(old_spec, old_p_schema, norm_cache=norm_cache)
        new_s = _normalize_schema(new_spec, new_p_schema, norm_cache=norm_cache)
        if not old_s or not new_s:
            continue

        old_type = _get_schema_type(old_s)
        new_type = _get_schema_type(new_s)
        label = f"{loc} parameter '{name}'"
        if old_type and new_type and old_type != new_type:
            changes.append(
                BreakingChange(
                    change_type=ChangeType.PARAMETER_TYPE_CHANGED,
                    method=method,
                    path=path,
                    field_path=name,
                    old_value=str(old_type),
                    new_value=str(new_type),
                    summary=f"{loc.capitalize()} parameter '{name}' type changed from '{old_type}' to '{new_type}'",
                )
            )
            continue

        changes.extend(
            _check_enum_removal(old_s, new_s, method=method, path=path, field_path=name, target_label=label)
        )
        changes.extend(
            _check_constraints_tightened(old_s, new_s, method=method, path=path, field_path=name, target_label=label)
        )

    return changes


INFERRED_MATCH_NOTE = " [inferred match, not confirmed by operationId: requires review]"
INFERRED_RENAME_NOTE = " [inferred rename (OpenAPI has no field identity): requires review]"


def _keep_inferred_notes(original: str, rewritten: str) -> str:
    """Carries inferred-match notes over when a change summary is rewritten for a caller context."""
    for note in (INFERRED_RENAME_NOTE, INFERRED_MATCH_NOTE):
        if note in original and note not in rewritten:
            rewritten = f"{rewritten}{note}"
    return rewritten


def _inferred(changes: list[BreakingChange], note: str) -> list[BreakingChange]:
    """Marks changes derived from a heuristic match as requiring human review (strict mode)."""
    return [
        c.model_copy(
            update={
                "requires_review": True,
                "summary": c.summary if c.summary.endswith(note) else f"{c.summary}{note}",
            }
        )
        for c in changes
    ]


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
        elif _has_external_ref(old_schemas[name]) or _has_external_ref(new_schemas[name]):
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
        summary = c.summary
        if caller_prefix:
            if c.field_path:
                summary = summary.replace(f"'{c.field_path}'", f"'{f_path}'", 1)
            elif f_path:
                summary = summary.replace("in schema", f"in '{f_path}'", 1).replace("on schema", f"on '{f_path}'", 1).replace("from schema", f"from '{f_path}'", 1)
        if req_ctx and req_ctx not in summary:
            summary = f"{summary}{req_ctx}"

    return BreakingChange(
        change_type=c.change_type,
        method=method,
        path=path,
        field_path=f_path,
        old_value=c.old_value,
        new_value=c.new_value,
        summary=_keep_inferred_notes(c.summary, summary),
        requires_review=c.requires_review,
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
    elif caller_prefix and f_path:
        summary = summary.replace("in schema", f"in '{f_path}'", 1).replace("on schema", f"on '{f_path}'", 1).replace("from schema", f"from '{f_path}'", 1)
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
        summary=_keep_inferred_notes(c.summary, summary),
        requires_review=c.requires_review,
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
        summary = c.summary
        if caller_prefix and c.field_path:
            summary = summary.replace(f"'{c.field_path}'", f"'{f_path}'", 1)
        elif caller_prefix and f_path:
            summary = summary.replace("in schema", f"in '{f_path}'", 1).replace("on schema", f"on '{f_path}'", 1).replace("from schema", f"from '{f_path}'", 1)

    return BreakingChange(
        change_type=c.change_type,
        method="SCHEMA",
        path=f"components.schemas.{schema_name}",
        field_path=f_path,
        old_value=c.old_value,
        new_value=c.new_value,
        summary=_keep_inferred_notes(c.summary, summary),
        requires_review=c.requires_review,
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

    has_ext = _has_external_ref(old_schema) or _has_external_ref(new_schema)

    # 1. Fast path: exact same $ref pointing to an unchanged schema (skip if external ref present)
    if not has_ext and isinstance(old_schema, dict) and isinstance(new_schema, dict):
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

    # 2. Short-circuit if schemas are structurally identical and contain no changed/external refs
    if (
        not has_ext
        and old_schema == new_schema
        and not _has_changed_ref(old_schema, ctx.changed_refs, ctx.has_changed_cache)
    ):
        return []

    # 3. Target request property summary context for downstream patching
    if not req_ctx and (depth == 0 or not prefix) and new_schema:
        summary_str = _summarize_schema_properties(new_spec, new_schema)
        if summary_str and summary_str != "any":
            req_ctx = f" [target request fields: {summary_str}]"

    # 3b. Check unsupported external $ref / narrowed multi-branch oneOf/anyOf before memoization/$ref unwrap
    ambig = _check_unsupported_or_ambiguous(
        old_spec,
        new_spec,
        old_schema,
        new_schema,
        method=method,
        path=path,
        field_path=prefix or None,
        req_ctx=req_ctx,
    )
    if ambig:
        return ambig

    # 4. Check memoization on $ref
    old_ref = old_schema.get("$ref") if isinstance(old_schema, dict) else None
    new_ref = new_schema.get("$ref") if isinstance(new_schema, dict) else None

    if old_ref and new_ref and old_ref.startswith("#/") and new_ref.startswith("#/"):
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

    # Request side: clients sending null break once null is no longer accepted.
    request_nullability: list[BreakingChange] = []
    if _is_nullable(old_spec, old_schema) and not _is_nullable(new_spec, new_schema):
        request_nullability.append(
            BreakingChange(
                change_type=ChangeType.REQUEST_FIELD_TYPE_CHANGED,
                method=method,
                path=path,
                field_path=prefix or None,
                old_value=f"{old_type or 'value'} | null",
                new_value=str(new_type or "value"),
                summary=f"Request field '{prefix or 'body'}' no longer accepts null{req_ctx}",
            )
        )

    if old_type == "array" or new_type == "array":
        array_changes: list[BreakingChange] = list(request_nullability)
        array_label = f"request field '{prefix}'" if prefix else "request body"
        array_changes.extend(
            _check_constraints_tightened(
                old_s,
                new_s,
                method=method,
                path=path,
                field_path=prefix or None,
                target_label=array_label,
                req_ctx=req_ctx,
            )
        )
        array_prefix = f"{prefix}[]" if prefix else "[]"
        array_changes.extend(
            _diff_request_schema(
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
        )
        return array_changes

    changes: list[BreakingChange] = list(request_nullability)
    req_label = f"request field '{prefix}'" if prefix else "request schema"
    changes.extend(
        _check_enum_removal(
            old_s,
            new_s,
            method=method,
            path=path,
            field_path=prefix or None,
            target_label=req_label,
            req_ctx=req_ctx,
        )
    )
    changes.extend(
        _check_constraints_tightened(
            old_s,
            new_s,
            method=method,
            path=path,
            field_path=prefix or None,
            target_label=req_label,
            req_ctx=req_ctx,
        )
    )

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

    _rename_start = len(changes)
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
    changes[_rename_start:] = _inferred(changes[_rename_start:], INFERRED_RENAME_NOTE)

    # Remaining removed properties (readOnly ones were never sent by clients)
    for old_name in sorted(removed_names - renamed_old):
        f_path = f"{prefix}.{old_name}" if prefix else old_name
        old_sub = _normalize_schema(old_spec, old_props[old_name], norm_cache=ctx.norm_cache)
        if old_sub.get("readOnly") is True or _sunset_passed(old_sub):
            continue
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

    # Remaining added properties (only breaking if required, client-supplied and without a default)
    for new_name in sorted(added_names - renamed_new):
        if new_name in new_req and not _server_fills(new_spec, new_props[new_name], ctx):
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

    # Common properties (a property that was readOnly was never sent, so its changes cannot break requests)
    for prop in sorted(common_names):
        f_path = f"{prefix}.{prop}" if prefix else prop
        if _normalize_schema(old_spec, old_props[prop], norm_cache=ctx.norm_cache).get("readOnly") is True:
            continue
        if prop not in old_req and prop in new_req and not _server_fills(new_spec, new_props[prop], ctx):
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


def _field_preserving_union_branch(
    old_spec: dict, new_spec: dict, old_schema: Any, new_schema: Any, ctx: DiffContext
) -> Any:
    """Branch of a new multi-branch oneOf/anyOf that keeps every property of the old (non-union) object."""
    old_res = _resolve_local_ref_only(old_spec, old_schema)
    new_res = _resolve_local_ref_only(new_spec, new_schema)
    if not isinstance(old_res, dict) or not isinstance(new_res, dict) or "oneOf" in old_res or "anyOf" in old_res:
        return None
    old_props = _normalize_schema(old_spec, old_schema, norm_cache=ctx.norm_cache).get("properties")
    if not isinstance(old_props, dict) or not old_props:
        return None
    for union_key in ("oneOf", "anyOf"):
        raw = new_res.get(union_key)
        branches = [b for b in raw if not _is_null_branch(new_spec, b)] if isinstance(raw, list) else []
        if len(branches) < 2:
            continue
        for branch in branches:
            props = _normalize_schema(new_spec, branch, norm_cache=ctx.norm_cache).get("properties")
            if isinstance(props, dict) and old_props.keys() <= props.keys():
                return branch
    return None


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

    has_ext = _has_external_ref(old_schema) or _has_external_ref(new_schema)

    # 1. Fast path: exact same $ref pointing to an unchanged schema (skip if external ref present)
    if not has_ext and isinstance(old_schema, dict) and isinstance(new_schema, dict):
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

    # 2. Short-circuit if schemas are structurally identical and contain no changed/external refs
    if (
        not has_ext
        and old_schema == new_schema
        and not _has_changed_ref(old_schema, ctx.changed_refs, ctx.has_changed_cache)
    ):
        return []

    # 2b. Check unsupported external $ref / narrowed multi-branch oneOf/anyOf
    ambig = _check_unsupported_or_ambiguous(
        old_spec,
        new_spec,
        old_schema,
        new_schema,
        method=method,
        path=path,
        field_path=prefix or None,
    )
    if ambig:
        return ambig

    # 2c. An object response widened into a union (e.g. oneOf[old, v2]): diff against the branch
    # that still carries every old field instead of reporting each field as removed.
    preserved = _field_preserving_union_branch(old_spec, new_spec, old_schema, new_schema, ctx)
    if preserved is not None:
        return _diff_response_schema(
            old_spec, new_spec, method, path, status_code, old_schema, preserved, prefix, depth + 1, ctx=ctx
        )

    # 3. Check memoization on $ref
    old_ref = old_schema.get("$ref") if isinstance(old_schema, dict) else None
    new_ref = new_schema.get("$ref") if isinstance(new_schema, dict) else None

    if old_ref and new_ref and old_ref.startswith("#/") and new_ref.startswith("#/"):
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

    # Response side: clients that never expected null break once it can be returned.
    response_nullability: list[BreakingChange] = []
    if _is_nullable(new_spec, new_schema) and not _is_nullable(old_spec, old_schema):
        response_nullability.append(
            BreakingChange(
                change_type=ChangeType.RESPONSE_FIELD_TYPE_CHANGED,
                method=method,
                path=path,
                field_path=prefix or None,
                old_value=str(old_type or "value"),
                new_value=f"{new_type or 'value'} | null",
                summary=f"Response field '{prefix or 'body'}' can now be null in {status_code} response",
            )
        )

    if old_type == "array" or new_type == "array":
        array_prefix = f"{prefix}[]" if prefix else "[]"
        return response_nullability + _diff_response_schema(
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

    changes: list[BreakingChange] = list(response_nullability)
    resp_label = f"response field '{prefix}'" if prefix else f"{status_code} response schema"
    changes.extend(
        _check_enum_removal(
            old_s,
            new_s,
            method=method,
            path=path,
            field_path=prefix or None,
            target_label=resp_label,
        )
    )
    # Only success (2xx) responses reach this function. A new enum value can break clients with
    # exhaustive handling, unless the API declares the enum extensible (x-extensible-enum).
    old_enum, new_enum = old_s.get("enum"), new_s.get("enum")
    if (
        isinstance(old_enum, list)
        and isinstance(new_enum, list)
        and "x-extensible-enum" not in old_s
        and "x-extensible-enum" not in new_s
    ):
        old_keys = {_val_key(v) for v in old_enum}
        added_values = [v for v in new_enum if _val_key(v) not in old_keys]
        if added_values:
            added_str = ", ".join(map(str, added_values))
            changes.append(
                BreakingChange(
                    change_type=ChangeType.RESPONSE_ENUM_VALUE_ADDED,
                    method=method,
                    path=path,
                    field_path=prefix or None,
                    old_value=", ".join(map(str, old_enum)) or None,
                    new_value=added_str,
                    summary=(
                        f"Enum value(s) [{added_str}] added to {resp_label}; exhaustive client handling "
                        "may need a new branch (review)"
                    ),
                    requires_review=True,
                )
            )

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

    _rename_start = len(changes)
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
    changes[_rename_start:] = _inferred(changes[_rename_start:], INFERRED_RENAME_NOTE)

    # Remaining removed response properties (writeOnly ones were never returned to clients)
    for old_name in sorted(removed_names - renamed_old):
        f_path = f"{prefix}.{old_name}" if prefix else old_name
        old_sub = _normalize_schema(old_spec, old_props[old_name], norm_cache=ctx.norm_cache)
        if old_sub.get("writeOnly") is True or _sunset_passed(old_sub):
            continue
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

    # Common properties (a property that was writeOnly was never returned, so its changes cannot break reads)
    for prop in sorted(common_names):
        f_path = f"{prefix}.{prop}" if prefix else prop
        if _normalize_schema(old_spec, old_props[prop], norm_cache=ctx.norm_cache).get("writeOnly") is True:
            continue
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

    has_ext = _has_external_ref(old_schema) or _has_external_ref(new_schema)

    # 1. Fast path: exact same $ref pointing to an unchanged schema (skip if external ref present)
    if not has_ext and isinstance(old_schema, dict) and isinstance(new_schema, dict):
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

    # 2. Short-circuit if schemas are structurally identical and contain no changed/external refs
    if (
        not has_ext
        and old_schema == new_schema
        and not _has_changed_ref(old_schema, ctx.changed_refs, ctx.has_changed_cache)
    ):
        return []

    # 2b. Check unsupported external $ref / narrowed multi-branch oneOf/anyOf
    ambig = _check_unsupported_or_ambiguous(
        old_spec,
        new_spec,
        old_schema,
        new_schema,
        method="SCHEMA",
        path=f"components.schemas.{schema_name}",
        field_path=prefix or None,
    )
    if ambig:
        return ambig

    # 3. Check memoization on $ref
    old_ref = old_schema.get("$ref") if isinstance(old_schema, dict) else None
    new_ref = new_schema.get("$ref") if isinstance(new_schema, dict) else None

    if old_ref and new_ref and old_ref.startswith("#/") and new_ref.startswith("#/"):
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
    schema_label = f"schema field '{prefix}' in '{schema_name}'" if prefix else f"schema '{schema_name}'"
    changes.extend(
        _check_enum_removal(
            old_s,
            new_s,
            method="SCHEMA",
            path=f"components.schemas.{schema_name}",
            field_path=prefix or None,
            target_label=schema_label,
        )
    )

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
        if _sunset_passed(old_sub):
            continue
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


def _effective_security(spec: dict, op: dict) -> list[dict[str, list[str]]]:
    """Resolve OpenAPI effective operation security (operation 'security' overrides root)."""
    raw = op["security"] if "security" in op else spec.get("security", [])
    if not isinstance(raw, list):
        return []
    return [entry for entry in raw if isinstance(entry, dict)]


def _diff_operation_security(
    old_spec: dict,
    new_spec: dict,
    method: str,
    path: str,
    old_op: dict,
    new_op: dict,
) -> list[BreakingChange]:
    """Detect added required auth schemes, removed auth options, or altered securityScheme defs."""
    old_eff = _effective_security(old_spec, old_op) or [{}]
    new_eff = _effective_security(new_spec, new_op) or [{}]

    def _option_satisfied(old_opt: dict[str, list[str]], new_opt: dict[str, list[str]]) -> bool:
        if not set(new_opt.keys()).issubset(old_opt.keys()):
            return False
        for scheme_name, req_scopes in new_opt.items():
            old_scopes = old_opt.get(scheme_name) or []
            if not set(req_scopes or []).issubset(old_scopes):
                return False
        return True

    old_public = any(len(opt) == 0 for opt in old_eff)
    new_public = any(len(opt) == 0 for opt in new_eff)

    if old_public and not new_public:
        schemes_desc = ", ".join(sorted({k for opt in new_eff for k in opt.keys()}))
        return [
            BreakingChange(
                change_type=ChangeType.SECURITY_REQUIREMENT_ADDED,
                method=method,
                path=path,
                old_value="public",
                new_value=schemes_desc or "authenticated",
                summary=f"Endpoint {method} {path} added required authentication ({schemes_desc})",
            )
        ]

    for old_opt in old_eff:
        if not any(_option_satisfied(old_opt, new_opt) for new_opt in new_eff):
            old_desc = ", ".join(sorted(old_opt.keys())) or "public"
            new_desc = "; ".join(", ".join(sorted(o.keys())) for o in new_eff) or "public"
            return [
                BreakingChange(
                    change_type=ChangeType.SECURITY_REQUIREMENT_ADDED,
                    method=method,
                    path=path,
                    old_value=old_desc,
                    new_value=new_desc,
                    summary=f"Security requirement on {method} {path} removed accepted auth option '{old_desc}'",
                )
            ]

    old_schemes = (old_spec.get("components") or {}).get("securitySchemes") or {}
    new_schemes = (new_spec.get("components") or {}).get("securitySchemes") or {}
    if isinstance(old_schemes, dict) and isinstance(new_schemes, dict):
        shared_refs = {k for opt in old_eff for k in opt.keys()} & {k for opt in new_eff for k in opt.keys()}
        for s_name in sorted(shared_refs):
            s_old = old_schemes.get(s_name)
            s_new = new_schemes.get(s_name)
            if isinstance(s_old, dict) and isinstance(s_new, dict):
                old_sig = (s_old.get("type"), s_old.get("scheme"), s_old.get("in"))
                new_sig = (s_new.get("type"), s_new.get("scheme"), s_new.get("in"))
                if old_sig != new_sig:
                    return [
                        BreakingChange(
                            change_type=ChangeType.SECURITY_REQUIREMENT_ADDED,
                            method=method,
                            path=path,
                            old_value="/".join(str(x or "") for x in old_sig),
                            new_value="/".join(str(x or "") for x in new_sig),
                            summary=f"Security scheme '{s_name}' on {method} {path} changed (type/scheme/in)",
                        )
                    ]

    return []


def _diff_operation_contract(
    old_spec: dict,
    new_spec: dict,
    method_upper: str,
    path: str,
    old_path_item: dict,
    new_path_item: dict,
    old_op: dict,
    new_op: dict,
    ctx: DiffContext,
) -> list[BreakingChange]:
    """Compare parameters, security, requestBody (requiredness, media types, schema), and responses."""
    changes: list[BreakingChange] = []

    # 1. Parameters
    old_params = _collect_parameters(old_spec, old_path_item, old_op)
    new_params = _collect_parameters(new_spec, new_path_item, new_op)
    changes.extend(
        _diff_parameters(old_spec, new_spec, method_upper, path, old_params, new_params, ctx=ctx)
    )

    # 2. Security requirements
    changes.extend(_diff_operation_security(old_spec, new_spec, method_upper, path, old_op, new_op))

    # 3. RequestBody: requiredness, media types, schema
    raw_old_rb = old_op.get("requestBody")
    raw_new_rb = new_op.get("requestBody")
    old_rb = _resolve_ref(old_spec, raw_old_rb) if isinstance(raw_old_rb, dict) else {}
    new_rb = _resolve_ref(new_spec, raw_new_rb) if isinstance(raw_new_rb, dict) else {}
    if not isinstance(old_rb, dict):
        old_rb = {}
    if not isinstance(new_rb, dict):
        new_rb = {}

    old_rb_req = bool(old_rb.get("required", False))
    new_rb_req = bool(new_rb.get("required", False))
    if not old_rb_req and new_rb_req:
        changes.append(
            BreakingChange(
                change_type=ChangeType.REQUEST_BODY_REQUIRED_CHANGED,
                method=method_upper,
                path=path,
                old_value="optional",
                new_value="required",
                summary=f"Request body for {method_upper} {path} became required",
            )
        )

    old_req_content = old_rb.get("content", {}) if isinstance(old_rb.get("content"), dict) else {}
    new_req_content = new_rb.get("content", {}) if isinstance(new_rb.get("content"), dict) else {}
    if old_req_content:
        remaining_mt = ", ".join(sorted(new_req_content.keys())) or None
        for mt in sorted(old_req_content.keys()):
            if mt not in new_req_content:
                changes.append(
                    BreakingChange(
                        change_type=ChangeType.REQUEST_MEDIA_TYPE_REMOVED,
                        method=method_upper,
                        path=path,
                        old_value=mt,
                        new_value=remaining_mt,
                        summary=f"Request media type '{mt}' was removed from {method_upper} {path}",
                    )
                )

    old_req_schema = _extract_media_schema(old_spec, old_op.get("requestBody"))
    new_req_schema = _extract_media_schema(new_spec, new_op.get("requestBody"))
    changes.extend(
        _diff_request_schema(old_spec, new_spec, method_upper, path, old_req_schema, new_req_schema, ctx=ctx)
    )

    # 4. Responses: status removals, media type removals, and 2xx schema diffing
    old_responses = old_op.get("responses", {}) or {}
    new_responses = new_op.get("responses", {}) or {}
    old_resp_map = {str(k): v for k, v in old_responses.items()} if isinstance(old_responses, dict) else {}
    new_resp_map = {str(k): v for k, v in new_responses.items()} if isinstance(new_responses, dict) else {}

    added_2xx = [c for c in sorted(new_resp_map.keys()) if c.startswith("2") and c not in old_resp_map]
    removed_2xx_pool = [c for c in sorted(old_resp_map.keys()) if c.startswith("2") and c not in new_resp_map]

    # A single replaced success code (e.g. 200 -> 201) is paired so its body schema is still
    # diffed, and the code change itself is reported: clients comparing `status == 200` break,
    # clients using `raise_for_status()`/`ok` do not. PatchPR cannot tell which, so it is a
    # review item rather than an auto-patch target. With several removed/added codes the
    # mapping is a guess, so nothing is paired and every removed code is flagged for review.
    paired_2xx: dict[str, str] = {}
    if len(removed_2xx_pool) == 1 and len(added_2xx) == 1:
        paired_2xx[removed_2xx_pool[0]] = added_2xx[0]
        changes.append(
            BreakingChange(
                change_type=ChangeType.RESPONSE_STATUS_REMOVED,
                method=method_upper,
                path=path,
                old_value=removed_2xx_pool[0],
                new_value=added_2xx[0],
                summary=(
                    f"Success status of {method_upper} {path} changed from '{removed_2xx_pool[0]}' "
                    f"to '{added_2xx[0]}'; code comparing the exact status code must be updated "
                    "(review: PatchPR cannot tell whether clients depend on it)"
                ),
                requires_review=True,
            )
        )
    ambiguous_2xx = set(removed_2xx_pool) if not paired_2xx and removed_2xx_pool and added_2xx else set()

    for code_str in sorted(old_resp_map.keys()):
        if code_str in new_resp_map:
            target_code = code_str
        elif code_str in paired_2xx:
            target_code = paired_2xx[code_str]
        else:
            if code_str in ambiguous_2xx:
                changes.append(
                    BreakingChange(
                        change_type=ChangeType.RESPONSE_STATUS_REMOVED,
                        method=method_upper,
                        path=path,
                        old_value=code_str,
                        new_value=", ".join(added_2xx),
                        summary=(
                            f"Response status '{code_str}' was removed from {method_upper} {path}; "
                            f"new success statuses {', '.join(added_2xx)} cannot be paired with "
                            "removed ones unambiguously (review)"
                        ),
                        requires_review=True,
                    )
                )
            elif code_str and code_str[0] in ("2", "3", "4"):
                changes.append(
                    BreakingChange(
                        change_type=ChangeType.RESPONSE_STATUS_REMOVED,
                        method=method_upper,
                        path=path,
                        old_value=code_str,
                        new_value=None,
                        summary=f"Response status '{code_str}' was removed from {method_upper} {path}",
                    )
                )
            continue

        old_resp_obj = _resolve_ref(old_spec, old_resp_map[code_str])
        new_resp_obj = _resolve_ref(new_spec, new_resp_map[target_code])

        old_resp_content = (
            old_resp_obj.get("content", {})
            if isinstance(old_resp_obj, dict) and isinstance(old_resp_obj.get("content"), dict)
            else {}
        )
        new_resp_content = (
            new_resp_obj.get("content", {})
            if isinstance(new_resp_obj, dict) and isinstance(new_resp_obj.get("content"), dict)
            else {}
        )
        if old_resp_content and not target_code.startswith(("4", "5")):
            remaining_resp_mt = ", ".join(sorted(new_resp_content.keys())) or None
            for mt in sorted(old_resp_content.keys()):
                if mt not in new_resp_content:
                    changes.append(
                        BreakingChange(
                            change_type=ChangeType.RESPONSE_MEDIA_TYPE_REMOVED,
                            method=method_upper,
                            path=path,
                            old_value=mt,
                            new_value=remaining_resp_mt,
                            summary=f"Response media type '{mt}' was removed from {target_code} response of {method_upper} {path}",
                        )
                    )

        if target_code.startswith("2"):
            old_resp_schema = _extract_media_schema(old_spec, old_resp_obj)
            new_resp_schema = _extract_media_schema(new_spec, new_resp_obj)
            changes.extend(
                _diff_response_schema(
                    old_spec,
                    new_spec,
                    method_upper,
                    path,
                    target_code,
                    old_resp_schema,
                    new_resp_schema,
                    ctx=ctx,
                )
            )

    return changes


_PATH_PARAM_RE = re.compile(r"\{([^{}]+)\}")


def _rename_path_params(spec: dict, path_item: dict, mapping: dict[str, str]) -> dict:
    """Returns a copy of path_item whose path parameters are renamed per mapping (new -> old)."""

    def _rename(params: Any) -> Any:
        if not isinstance(params, list):
            return params
        renamed = []
        for raw in params:
            param = _resolve_ref(spec, raw)
            if isinstance(param, dict) and param.get("in") == "path" and param.get("name") in mapping:
                param = {**param, "name": mapping[param["name"]]}
                renamed.append(param)
            else:
                renamed.append(raw)
        return renamed

    item = dict(path_item)
    if "parameters" in item:
        item["parameters"] = _rename(item["parameters"])
    for method in HTTP_METHODS:
        op = item.get(method)
        if isinstance(op, dict) and "parameters" in op:
            item[method] = {**op, "parameters": _rename(op["parameters"])}
    return item


def _align_renamed_path_templates(old_paths: dict, new_paths: dict, new_spec: dict) -> dict:
    """Treats `/users/{id}` -> `/users/{userId}` as the same endpoint.

    Path parameter names never appear on the wire, so a pure rename is not a breaking change.
    Returns a copy of new_paths where each such renamed template is stored under its old key
    with its path parameters renamed back (matched by position), so the normal per-operation
    diff reports only real changes (a changed parameter type, a removed field, ...).
    Ambiguous cases (several candidate templates) are left alone.
    """
    def _shape(path: str) -> str:
        return _PATH_PARAM_RE.sub("{}", path)

    removed = [p for p in old_paths if p not in new_paths and isinstance(old_paths[p], dict)]
    added = [p for p in new_paths if p not in old_paths and isinstance(new_paths[p], dict)]
    if not removed or not added:
        return new_paths
    aligned = dict(new_paths)
    for old_path in removed:
        candidates = [p for p in added if _shape(p) == _shape(old_path)]
        if len(candidates) != 1 or sum(_shape(o) == _shape(old_path) for o in removed) != 1:
            continue
        new_path = candidates[0]
        old_names = _PATH_PARAM_RE.findall(old_path)
        new_names = _PATH_PARAM_RE.findall(new_path)
        if len(set(new_names)) != len(new_names):
            continue
        mapping = {n: o for n, o in zip(new_names, old_names) if n != o}
        aligned[old_path] = _rename_path_params(new_spec, new_paths[new_path], mapping)
        del aligned[new_path]
        added.remove(new_path)
    return aligned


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
    new_paths = _align_renamed_path_templates(old_paths, new.get("paths", {}) or {}, new)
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
                    matched_by_operation_id = False

                    # Try matching operationId in added paths
                    if isinstance(old_op, dict) and "operationId" in old_op:
                        for ap in added_paths:
                            target_op = new_paths[ap].get(method)
                            if isinstance(target_op, dict) and target_op.get("operationId") == old_op.get("operationId"):
                                matched_new_path = ap
                                matched_by_operation_id = True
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

                        move_start = len(changes)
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

                        changes.extend(
                            _diff_operation_contract(
                                old,
                                new,
                                method.upper(),
                                path,
                                old_path_item,
                                new_paths[matched_new_path],
                                old_op,
                                new_op,
                                ctx,
                            )
                        )
                        if not matched_by_operation_id:
                            changes[move_start:] = _inferred(changes[move_start:], INFERRED_MATCH_NOTE)
                    elif not _sunset_passed(old_op):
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

                method_inferred = False
                if not matched_new_method and len(old_active_methods) == 1 and len(added_methods) == 1:
                    matched_new_method = added_methods[0]
                    method_inferred = True

                if matched_new_method:
                    method_change = BreakingChange(
                        change_type=ChangeType.ENDPOINT_METHOD_CHANGED,
                        method=method.upper(),
                        path=path,
                        old_value=method.upper(),
                        new_value=matched_new_method.upper(),
                        summary=f"Endpoint {path} method changed from {method.upper()} to {matched_new_method.upper()}",
                    )
                    if method_inferred:
                        method_change = _inferred([method_change], INFERRED_MATCH_NOTE)[0]
                    changes.append(method_change)
                elif not _sunset_passed(old_op):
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
                changes.extend(
                    _diff_operation_contract(
                        old,
                        new,
                        method.upper(),
                        path,
                        old_path_item,
                        new_path_item,
                        old_op,
                        new_op,
                        ctx,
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
