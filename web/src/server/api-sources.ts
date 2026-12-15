// API sources (spec repositories or hosted OpenAPI URLs) and their subscribed client repositories.
// Whitelists what the browser receives and what is forwarded to /tenants/{id}/api-sources.
// Pure functions: unit-tested without Next.js. Field names mirror patchpr/api/routes/api_sources.py.

import type { NextResponse } from "next/server";

import type { Json } from "./sanitize";

export const SOURCE_TYPES = ["github_repo", "hosted_url"] as const;
export type SourceType = (typeof SOURCE_TYPES)[number];

export const MAX_TEST_CMD_LENGTH = 500;
export const MAX_NAME_LENGTH = 200;
export const MAX_SPEC_URL_LENGTH = 2048;
export const MAX_INITIAL_TARGETS = 20;

const SOURCE_FIELDS = [
  "id", "name", "source_type", "repo_full_name", "spec_path", "base_branch",
  "verification_status", "verification_error", "verification_checked_at",
  "spec_url", "poll_interval_minutes", "last_spec_sha256", "last_polled_at", "last_poll_error",
  "poll_requested_at", "created_at", "updated_at",
] as const;
const TARGET_FIELDS = [
  "id", "api_source_id", "target_repo", "base_branch", "test_cmd",
  "verification_status", "verification_error", "verification_checked_at", "created_at",
] as const;

function isObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function pick(value: Json, fields: readonly string[]): Json {
  const out: Json = {};
  for (const field of fields) out[field] = value[field] ?? null;
  return out;
}

export function sanitizeTarget(value: unknown): Json | null {
  return isObject(value) && typeof value.id === "string" ? pick(value, TARGET_FIELDS) : null;
}

/** One source with only whitelisted fields and its sanitized `targets` (never tenant ids etc.). */
export function sanitizeSource(value: unknown): Json | null {
  if (!isObject(value) || typeof value.id !== "string") return null;
  const targets = Array.isArray(value.targets) ? value.targets.map(sanitizeTarget).filter((t): t is Json => t !== null) : [];
  return { ...pick(value, SOURCE_FIELDS), targets };
}

/** GET payload (an array) -> sources, or null when the shape is wrong. */
export function sanitizeSourceList(value: unknown): Json[] | null {
  if (!Array.isArray(value)) return null;
  return value.map(sanitizeSource).filter((s): s is Json => s !== null);
}

export function isSourceType(value: unknown): value is SourceType {
  return typeof value === "string" && (SOURCE_TYPES as readonly string[]).includes(value);
}

type Built = { ok: true; body: Json } | { ok: false; error: string };

function trimmed(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

/** Builds one subscription body: target_repo (required), optional base_branch and test_cmd. */
export function buildTargetBody(raw: unknown): Built {
  if (!isObject(raw)) return { ok: false, error: "Each client repository must be an object." };
  const targetRepo = trimmed(raw.target_repo);
  if (!targetRepo) return { ok: false, error: "Client repository (owner/name) is required." };
  const body: Json = { target_repo: targetRepo };
  const branch = trimmed(raw.base_branch);
  if (branch) body.base_branch = branch;
  if (raw.test_cmd !== undefined && raw.test_cmd !== null && typeof raw.test_cmd !== "string") {
    return { ok: false, error: "test_cmd must be a string." };
  }
  const testCmd = trimmed(raw.test_cmd);
  if (testCmd) {
    if (testCmd.length > MAX_TEST_CMD_LENGTH) return { ok: false, error: "Test command is too long." };
    body.test_cmd = testCmd;
  }
  return { ok: true, body };
}

function defaultName(type: SourceType, repo?: string, url?: string): string | undefined {
  if (type === "github_repo" && repo) return repo.split("/").pop() || repo;
  if (type === "hosted_url" && url) {
    try {
      return new URL(url).hostname;
    } catch {
      return undefined;
    }
  }
  return undefined;
}

/**
 * Builds the POST /tenants/{id}/api-sources body: only the fields of the chosen source_type are
 * forwarded (the API rejects the others), plus optional initial targets. The API re-validates
 * everything (repository slugs, HTTPS + internal-address checks, test command allowlist).
 */
export function buildCreateSourceBody(raw: Record<string, unknown> | null): Built {
  if (!raw) return { ok: false, error: "Invalid request body." };
  if (!isSourceType(raw.source_type)) {
    return { ok: false, error: 'source_type must be "github_repo" or "hosted_url".' };
  }
  const type = raw.source_type;
  const body: Json = { source_type: type };
  if (type === "github_repo") {
    const repo = trimmed(raw.repo_full_name);
    if (!repo) return { ok: false, error: "Spec repository (owner/name) is required." };
    body.repo_full_name = repo;
    body.spec_path = trimmed(raw.spec_path) ?? "openapi.json";
    const branch = trimmed(raw.base_branch);
    if (branch) body.base_branch = branch;
  } else {
    const url = trimmed(raw.spec_url);
    if (!url) return { ok: false, error: "Spec URL is required." };
    if (url.length > MAX_SPEC_URL_LENGTH) return { ok: false, error: "Spec URL is too long." };
    if (!/^https:\/\//i.test(url)) return { ok: false, error: "Spec URL must start with https://." };
    body.spec_url = url;
    if (raw.poll_interval_minutes !== undefined && raw.poll_interval_minutes !== null) {
      const minutes = Number(raw.poll_interval_minutes);
      if (!Number.isInteger(minutes) || minutes < 1 || minutes > 100_000) {
        return { ok: false, error: "Poll interval must be a whole number of minutes." };
      }
      body.poll_interval_minutes = minutes; // the API clamps to 15..1440
    }
  }
  const name = trimmed(raw.name) ?? defaultName(type, body.repo_full_name as string, body.spec_url as string);
  if (!name) return { ok: false, error: "Name is required." };
  if (name.length > MAX_NAME_LENGTH) return { ok: false, error: "Name is too long." };
  body.name = name;
  if (raw.targets !== undefined) {
    if (!Array.isArray(raw.targets) || raw.targets.length > MAX_INITIAL_TARGETS) {
      return { ok: false, error: `targets must be a list of at most ${MAX_INITIAL_TARGETS} client repositories.` };
    }
    const targets: Json[] = [];
    for (const item of raw.targets) {
      const built = buildTargetBody(item);
      if (!built.ok) return built;
      targets.push(built.body);
    }
    if (targets.length) body.targets = targets;
  }
  return { ok: true, body };
}

/** PATCH body: only test_cmd (blank -> null, which clears it) and/or base_branch are forwarded. */
export function buildTargetPatchBody(raw: Record<string, unknown> | null): Built {
  if (!raw) return { ok: false, error: "Invalid request body." };
  const body: Json = {};
  if ("test_cmd" in raw) {
    const value = raw.test_cmd;
    if (value !== null && typeof value !== "string") return { ok: false, error: "test_cmd must be a string or null." };
    const testCmd = typeof value === "string" && value.trim() ? value.trim() : null;
    if (testCmd && testCmd.length > MAX_TEST_CMD_LENGTH) return { ok: false, error: "Test command is too long." };
    body.test_cmd = testCmd;
  }
  if ("base_branch" in raw) {
    const branch = trimmed(raw.base_branch);
    if (!branch) return { ok: false, error: "base_branch cannot be empty." };
    body.base_branch = branch;
  }
  if (!Object.keys(body).length) return { ok: false, error: "Nothing to update: send test_cmd and/or base_branch." };
  return { ok: true, body };
}

/** Marks a BFF response as never cacheable (also set for /api/* in next.config.ts). */
export function noStore<T extends NextResponse>(response: T): T {
  response.headers.set("Cache-Control", "no-store");
  return response;
}
