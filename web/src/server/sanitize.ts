// Shapes what the browser receives from PatchPR API payloads, and turns API errors into readable
// messages. Pure functions: unit-tested without Next.js.

/**
 * Worker-internal claim fields. They appear on jobs (MigrationJob.claimed_by, claim_token,
 * lease_expires_at) and inside `job_claimed` event details (worker_id, claim_token,
 * previous_claimed_by). They are removed at any depth before JSON reaches the browser.
 */
const INTERNAL_FIELDS = new Set(["claim_token", "claimed_by", "previous_claimed_by", "worker_id", "lease_expires_at"]);
const MAX_DEPTH = 8;
const MAX_MESSAGE_LENGTH = 300;

export type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Deep copy without internal claim fields (and nothing nested deeper than MAX_DEPTH). */
export function stripInternal(value: unknown, depth = 0): unknown {
  if (depth > MAX_DEPTH) return null;
  if (Array.isArray(value)) return value.map((item) => stripInternal(item, depth + 1));
  if (!isObject(value)) return value;
  const copy: Json = {};
  for (const [key, item] of Object.entries(value)) {
    if (!INTERNAL_FIELDS.has(key)) copy[key] = stripInternal(item, depth + 1);
  }
  return copy;
}

/** Removes worker-internal fields from a job (at any depth). */
export function sanitizeJob(job: unknown): Json {
  const clean = stripInternal(job);
  return isObject(clean) ? clean : {};
}

export type PullRequestStatus = "open" | "draft";

export interface PullRequestSummary {
  github_pr_url: string;
  pr_number: number | null;
  branch_name: string;
  /** "draft" = a GitHub draft PR opened for needs_review work (never verified). */
  status: PullRequestStatus;
}

const BASELINE_VERDICTS = new Set(["failed_before_passed_after", "passed_before_and_after", "still_failing", "regressed"]);
const CHECK_STATUSES = new Set(["passed", "failed", "timed_out", "skipped"]);
const MAX_BASELINE_CHECKS = 20;
const MAX_CHECK_OUTPUT = 4000;
const MAX_CHECK_TEXT = 500;

function boundedText(value: unknown, max: number): string | null {
  return typeof value === "string" ? value.slice(0, max) : null;
}

/** Pre-patch baseline checks: known fields only, bounded, unknown statuses dropped. */
export function sanitizeBaselineChecks(value: unknown): Json[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter(isObject)
    .filter((check) => typeof check.status === "string" && CHECK_STATUSES.has(check.status))
    .slice(0, MAX_BASELINE_CHECKS)
    .map((check) => ({
      name: boundedText(check.name, MAX_CHECK_TEXT) ?? "",
      status: check.status,
      command: boundedText(check.command, MAX_CHECK_TEXT),
      duration_seconds: typeof check.duration_seconds === "number" && Number.isFinite(check.duration_seconds) ? check.duration_seconds : null,
      output_summary: boundedText(check.output_summary, MAX_CHECK_OUTPUT),
    }));
}

/** Event details: internal fields stripped; baseline proof fields shaped explicitly. */
function sanitizeDetails(details: Json): Json {
  const clean = sanitizeJob(details);
  if ("baseline_checks" in clean) clean.baseline_checks = sanitizeBaselineChecks(clean.baseline_checks);
  if ("baseline_verdict" in clean) {
    clean.baseline_verdict = typeof clean.baseline_verdict === "string" && BASELINE_VERDICTS.has(clean.baseline_verdict) ? clean.baseline_verdict : null;
  }
  if ("baseline_summary" in clean) clean.baseline_summary = boundedText(clean.baseline_summary, MAX_CHECK_TEXT * 2);
  return clean;
}

export function pickPullRequest(pr: unknown): PullRequestSummary | null {
  if (!isObject(pr) || typeof pr.github_pr_url !== "string" || !/^https:\/\//.test(pr.github_pr_url)) return null;
  return {
    github_pr_url: pr.github_pr_url,
    pr_number: typeof pr.pr_number === "number" ? pr.pr_number : null,
    branch_name: typeof pr.branch_name === "string" ? pr.branch_name : "",
    status: pr.status === "draft" ? "draft" : "open",
  };
}

function sanitizeEvent(event: unknown): Json | null {
  if (!isObject(event)) return null;
  return {
    id: event.id,
    event_type: typeof event.event_type === "string" ? event.event_type : "event",
    details: isObject(event.details) ? sanitizeDetails(event.details) : {},
    created_at: event.created_at,
  };
}

/** GET /jobs/{id} -> { job, events, pull_request } with internal fields removed everywhere. */
export function sanitizeJobDetail(detail: unknown): { job: Json; events: Json[]; pull_request: PullRequestSummary | null } {
  if (!isObject(detail)) return { job: {}, events: [], pull_request: null };
  return {
    job: sanitizeJob(detail.job),
    events: Array.isArray(detail.events) ? detail.events.map(sanitizeEvent).filter((e): e is Json => e !== null) : [],
    pull_request: pickPullRequest(detail.pull_request),
  };
}

/** GET /jobs -> { jobs, count, next_cursor } with every job sanitized. */
export function sanitizeJobList(list: unknown): { jobs: Json[]; count: number; next_cursor: string | null } {
  if (!isObject(list) || !Array.isArray(list.jobs)) return { jobs: [], count: 0, next_cursor: null };
  const jobs = list.jobs.filter(isObject).map(sanitizeJob);
  return {
    jobs,
    count: jobs.length,
    next_cursor: typeof list.next_cursor === "string" ? list.next_cursor : null,
  };
}

function pick(value: unknown, fields: readonly string[]): Json | null {
  if (!isObject(value)) return null;
  const out: Json = {};
  for (const field of fields) out[field] = value[field] ?? null;
  return out;
}

// Field lists mirror the API contract (tenant_repositories columns; ProviderKeyMetadataResponse).
const REPOSITORY_FIELDS = [
  "id", "full_name", "target_repo", "spec_path", "base_branch", "created_at",
  "verification_status", "verification_error", "verification_checked_at", "test_cmd",
] as const;
const KEY_FIELDS = ["provider", "last4", "status", "model", "kek_version", "created_at", "last_verified_at"] as const;

export function sanitizeRepository(value: unknown): Json | null {
  return pick(value, REPOSITORY_FIELDS);
}

export function sanitizeKey(value: unknown): Json | null {
  return pick(value, KEY_FIELDS);
}

/** Maps an array payload through `fn`, or returns null when the payload is not an array. */
export function sanitizeArray(value: unknown, fn: (item: unknown) => Json | null): Json[] | null {
  if (!Array.isArray(value)) return null;
  return value.map(fn).filter((item): item is Json => item !== null);
}

function clip(text: string): string {
  return text.length > MAX_MESSAGE_LENGTH ? `${text.slice(0, MAX_MESSAGE_LENGTH)}…` : text;
}

/** Readable message for a PatchPR API error response (FastAPI detail string or 422 array). */
export function describeApiError(status: number, payload: unknown): string {
  if (status === 503 && isObject(payload) && payload.error === "database_busy") {
    return "PatchPR is busy right now. Please try again in a few seconds.";
  }
  if (status === 429) return "Rate limit reached. Please wait a minute and try again.";
  if (status === 401) return "Your session is no longer valid. Please sign in again.";
  // Server-side failures never pass their text through (it could carry internals).
  if (status >= 500) return "PatchPR API is unavailable right now. Please try again shortly.";
  const detail = isObject(payload) ? payload.detail : undefined;
  if (Array.isArray(detail)) {
    const messages = detail
      .filter(isObject)
      .slice(0, 5)
      .map((item) => {
        const loc = Array.isArray(item.loc) ? item.loc.filter((p) => p !== "body").join(".") : "";
        const msg = typeof item.msg === "string" ? item.msg.replace(/^Value error, /, "") : "invalid value";
        return loc ? `${loc}: ${msg}` : msg;
      });
    if (messages.length) return clip(messages.join("; "));
  }
  if (typeof detail === "string" && detail) return FRIENDLY_DETAILS[detail] ?? clip(detail);
  return `Request failed (${status}).`;
}

const FRIENDLY_DETAILS: Record<string, string> = {
  provider_key_invalid: "The provider rejected this API key. Check it and try again.",
  tenant_github_installation_required: "This workspace has no GitHub App installation yet.",
  tenant_api_key_required: "Sign in with a tenant key (ppr_tnt_…), not an admin key.",
  installation_required: "Connect a GitHub App installation to use this workspace.",
  installation_not_accessible: "GitHub does not list this installation for your account.",
  installation_already_linked: "This installation is already connected to another PatchPR workspace.",
  github_token_expired: "Your GitHub authorization expired. Sign in with GitHub again to browse repositories.",
  github_code_invalid: "GitHub sign-in did not complete. Please try again.",
  invalid_redirect_uri: "This site is not allowed to sign in with GitHub.",
  invalid_installation_id: "Invalid installation.",
};
