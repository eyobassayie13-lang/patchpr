"""Deterministic OpenAPI 3.0/3.1 breaking change differ."""

import difflib
from pathlib import Path
from typing import Any
import yaml

from patchpr.models import BreakingChange, ChangeType

HTTP_METHODS = ("get", "post", "put", "patch", "delete")


def load_spec(source: dict | str | Path) -> dict:
    """Load an OpenAPI spec from a dictionary, file path, or YAML/JSON string."""
    if isinstance(source, dict):
        return source
    if isinstance(source, Path):
        with open(source, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    if isinstance(source, str):
        if "\n" not in source and len(source) < 4096:
            path = Path(source)
            if path.is_file():
                with open(path, "r", encoding="utf-8") as f:
                    return yaml.safe_load(f) or {}
        loaded = yaml.safe_load(source)
        if isinstance(loaded, dict):
            return loaded
        raise ValueError("Provided string did not parse into an OpenAPI spec dictionary.")
    raise ValueError(f"Unsupported spec source type: {type(source)}")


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


def _normalize_schema(spec: dict, schema: Any, visited: set[str] | None = None) -> dict:
    """Resolve refs and merge allOf schemas into a flattened representation."""
    if not isinstance(schema, dict):
        return {}
    schema = _resolve_ref(spec, schema, visited)
    if not isinstance(schema, dict):
        return {}

    if "allOf" in schema:
        merged_props: dict[str, Any] = {}
        merged_required: list[str] = []
        schema_type = schema.get("type", "object")

        for sub in schema["allOf"]:
            sub_norm = _normalize_schema(spec, sub, visited)
            if "properties" in sub_norm and isinstance(sub_norm["properties"], dict):
                merged_props.update(sub_norm["properties"])
            if "required" in sub_norm and isinstance(sub_norm["required"], list):
                merged_required.extend(sub_norm["required"])
            if "type" in sub_norm:
                schema_type = sub_norm["type"]

        base = {k: v for k, v in schema.items() if k != "allOf"}
        base["type"] = schema_type
        base["properties"] = {**merged_props, **base.get("properties", {})}
        base["required"] = list(set(merged_required + base.get("required", [])))
        return base

    return schema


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
) -> list[tuple[str, str]]:
    """Heuristic matching for renamed fields within the same schema level."""
    candidates = []
    for old_name in sorted(removed_names):
        old_sub = _normalize_schema(old_spec, old_props.get(old_name, {}))
        old_type = old_sub.get("type") or ("object" if "properties" in old_sub else None)

        for new_name in sorted(added_names):
            new_sub = _normalize_schema(new_spec, new_props.get(new_name, {}))
            new_type = new_sub.get("type") or ("object" if "properties" in new_sub else None)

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
        if substring or ratio >= 0.5 or (len(removed_names) == 1 and len(added_names) == 1):
            renames.append((old_name, new_name))
            matched_old.add(old_name)
            matched_new.add(new_name)

    return renames


def _diff_request_schema(
    old_spec: dict,
    new_spec: dict,
    method: str,
    path: str,
    old_schema: Any,
    new_schema: Any,
    prefix: str = "",
    depth: int = 0,
) -> list[BreakingChange]:
    """Recursively compare request schemas."""
    if depth > 20:
        return []

    old_s = _normalize_schema(old_spec, old_schema)
    new_s = _normalize_schema(new_spec, new_schema)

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
                    summary=f"Required request field '{field_path}' was added",
                )
            )
        return changes

    if old_s and not new_s:
        return []

    old_type = old_s.get("type") or ("object" if "properties" in old_s else None)
    new_type = new_s.get("type") or ("object" if "properties" in new_s else None)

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
                summary=f"Request field '{field_path or 'body'}' type changed from '{old_type}' to '{new_type}'",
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
        old_spec, new_spec, old_props, new_props, removed_names, added_names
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
                summary=f"Request field '{old_f_path}' was renamed to '{new_name}'",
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
            )
        )

    # Remaining removed properties
    for old_name in sorted(removed_names - renamed_old):
        f_path = f"{prefix}.{old_name}" if prefix else old_name
        old_sub = _normalize_schema(old_spec, old_props[old_name])
        changes.append(
            BreakingChange(
                change_type=ChangeType.REQUEST_FIELD_REMOVED,
                method=method,
                path=path,
                field_path=f_path,
                old_value=old_sub.get("type"),
                new_value=None,
                summary=f"Request field '{f_path}' was removed",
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
                    summary=f"Required request field '{f_path}' was added",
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
                    summary=f"Request field '{f_path}' became required",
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
) -> list[BreakingChange]:
    """Recursively compare 2xx response schemas for removed or type-changed fields."""
    if depth > 20:
        return []

    old_s = _normalize_schema(old_spec, old_schema)
    new_s = _normalize_schema(new_spec, new_schema)

    if not old_s or not new_s:
        return []

    old_type = old_s.get("type") or ("object" if "properties" in old_s else None)
    new_type = new_s.get("type") or ("object" if "properties" in new_s else None)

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
        )

    changes: list[BreakingChange] = []
    old_props = old_s.get("properties", {})
    new_props = new_s.get("properties", {})

    avail_summary = ""
    if new_props:
        fields_str = ", ".join(
            f"{k}: {_normalize_schema(new_spec, v).get('type', 'any') if isinstance(v, dict) else 'any'}"
            for k, v in sorted(new_props.items())
        )
        avail_summary = f" [available response fields: {{{fields_str}}}]"

    removed_names = set(old_props.keys()) - set(new_props.keys())
    added_names = set(new_props.keys()) - set(old_props.keys())
    common_names = set(old_props.keys()) & set(new_props.keys())

    # Detect heuristic renames in response schema
    renames = _detect_field_renames(
        old_spec, new_spec, old_props, new_props, removed_names, added_names
    )
    renamed_old = {r[0] for r in renames}
    renamed_new = {r[1] for r in renames}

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
            )
        )

    # Remaining removed response properties
    for old_name in sorted(removed_names - renamed_old):
        f_path = f"{prefix}.{old_name}" if prefix else old_name
        old_sub = _normalize_schema(old_spec, old_props[old_name])
        changes.append(
            BreakingChange(
                change_type=ChangeType.RESPONSE_FIELD_REMOVED,
                method=method,
                path=path,
                field_path=f_path,
                old_value=old_sub.get("type"),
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
                                r_norm = _normalize_schema(new, r_schema)
                                for pk, pv in r_norm.get("properties", {}).items():
                                    pv_norm = _normalize_schema(new, pv) if isinstance(pv, dict) else {}
                                    resp_fields_map[pk] = pv_norm.get("type", "any")

                        resp_ctx = ""
                        if resp_fields_map:
                            fields_str = ", ".join(f"{k}: {v}" for k, v in sorted(resp_fields_map.items()))
                            resp_ctx = f" [target 2xx response fields: {{{fields_str}}}]"

                        changes.append(
                            BreakingChange(
                                change_type=ChangeType.ENDPOINT_REMOVED,
                                method=method.upper(),
                                path=path,
                                old_value=path,
                                new_value=matched_new_path,
                                summary=f"Endpoint {method.upper()} {path} was moved to {method.upper()} {matched_new_path}{resp_ctx}",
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
                            _diff_request_schema(old, new, method.upper(), path, old_req_schema, new_req_schema)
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
                    _diff_request_schema(old, new, method.upper(), path, old_req_schema, new_req_schema)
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
                            )
                        )

    # Sort deterministically
    return sorted(
        changes,
        key=lambda c: (c.path, c.method, c.change_type.value, c.field_path or ""),
    )
