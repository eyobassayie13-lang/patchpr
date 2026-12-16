// Browser-side client for this app's own /api/* routes (never the PatchPR API directly).

export interface Tenant {
  id: string;
  name: string;
  slug: string | null;
  github_installation_id: string | null;
  daily_job_limit: number;
  max_tokens_per_job: number;
  created_at: string;
}

export interface ProviderKey {
  provider: Provider;
  last4: string;
  status: string;
  model: string | null;
  kek_version: string;
  created_at: string;
  last_verified_at: string | null;
}

export interface Repository {
  id: string;
  full_name: string;
  target_repo: string;
  spec_path: string;
  base_branch: string;
  created_at: string;
  verification_status: "pending" | "verified" | "rejected" | string;
  verification_error: string | null;
  verification_checked_at: string | null;
  test_cmd: string | null; // saved verification command for webhook jobs; null = auto-detect
}

export type VerificationStatus = "pending" | "verified" | "rejected" | string;

/** A client repository subscribed to an API source (many-to-many). */
export interface ApiSourceTarget {
  id: string;
  api_source_id: string;
  target_repo: string;
  base_branch: string;
  test_cmd: string | null; // null = auto-detect
  verification_status: VerificationStatus;
  verification_error: string | null;
  verification_checked_at: string | null;
  created_at: string;
}

/** Where an OpenAPI spec lives: a file in a GitHub repository, or a hosted HTTPS URL. */
export interface ApiSource {
  id: string;
  name: string;
  source_type: "github_repo" | "hosted_url";
  repo_full_name: string | null;
  spec_path: string | null;
  base_branch: string | null;
  verification_status: VerificationStatus;
  verification_error: string | null;
  verification_checked_at: string | null;
  spec_url: string | null;
  poll_interval_minutes: number;
  last_spec_sha256: string | null;
  last_polled_at: string | null;
  last_poll_error: string | null;
  poll_requested_at: string | null;
  created_at: string;
  updated_at: string;
  targets: ApiSourceTarget[];
}

export interface PullRequest {
  github_pr_url: string;
  pr_number: number | null;
  branch_name: string;
  /** "draft": a GitHub draft PR for needs_review (unverified) work. */
  status?: "open" | "draft";
}

/** Pre-patch baseline vs post-patch verdict (baseline_verdict in event details). */
export type BaselineVerdict = "failed_before_passed_after" | "passed_before_and_after" | "still_failing" | "regressed";

export interface Job {
  id: string;
  repo_slug: string;
  status: string;
  error_stage: string | null;
  error_message: string | null;
  attempts: number;
  tokens_used: number;
  base_branch: string | null;
  created_at: string;
  updated_at: string;
  pull_request?: PullRequest | null;
  pull_request_error?: boolean; // PR link lookup failed for this job only
}

/** One verification command run (CheckResult in event details). */
export interface CheckResult {
  name?: string;
  status?: "passed" | "failed" | "timed_out" | "skipped" | string;
  command?: string | null;
  duration_seconds?: number | null;
  output_summary?: string | null;
}

/** One detected breaking API change (BreakingChange in event details). */
export interface BreakingChange {
  change_type?: string;
  method?: string;
  path?: string;
  summary?: string;
  requires_review?: boolean;
}

export interface JobEvent {
  id: string;
  event_type: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface JobDetail {
  job: Job;
  events: JobEvent[];
  pull_request: PullRequest | null;
}

/** How the browser session signed in (from /api/me). */
export type AuthInfo = { type: "oauth"; githubLogin: string } | { type: "tenant_key" };

export interface Installation {
  id: string;
  account_login: string;
  account_type: string;
}

export interface GitHubRepository {
  full_name: string;
  default_branch: string;
  private: boolean;
}

// `code` is set for errors the UI acts on (e.g. installation_required, github_token_expired).
export type ApiResult<T> = { ok: true; data: T } | { ok: false; status: number; error: string; code?: string };

export class SignedOutError extends Error {}

/** Calls /api/*. Throws SignedOutError on 401 so the app can return to the sign-in view. */
export async function api<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<ApiResult<T>> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: init.method ?? "GET",
      headers: init.body !== undefined ? { "Content-Type": "application/json" } : undefined,
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
      cache: "no-store",
      credentials: "same-origin",
    });
  } catch {
    return { ok: false, status: 0, error: "Network error. Check your connection and try again." };
  }
  let data: unknown = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  if (response.status === 401) throw new SignedOutError();
  if (response.ok && (typeof data !== "object" || data === null)) {
    return { ok: false, status: response.status, error: "Unexpected response. Please try again." };
  }
  if (!response.ok) {
    const error =
      typeof data === "object" && data !== null && typeof (data as { error?: unknown }).error === "string"
        ? (data as { error: string }).error
        : `Request failed (${response.status}).`;
    const code = typeof data === "object" && data !== null ? (data as { code?: unknown }).code : undefined;
    return typeof code === "string" ? { ok: false, status: response.status, error, code } : { ok: false, status: response.status, error };
  }
  return { ok: true, data: data as T };
}

export const RETRYABLE_JOB_STATUSES = new Set(["failed", "needs_review", "no_impact", "cancelled"]);
export const CANCELLABLE_JOB_STATUSES = new Set(["pending", "queued"]);
export const MAX_ATTEMPTS = 3;

export type Provider = "groq" | "gemini" | "openai" | "anthropic" | "openrouter";

// Mirrors ALLOWED_TENANT_MODELS in patchpr/models.py; the first entry is the form's default.
export const MODELS: Record<Provider, string[]> = {
  groq: ["openai/gpt-oss-20b", "openai/gpt-oss-120b", "qwen/qwen3.8-27b"],
  gemini: ["gemini-3.8-flash", "gemini-3.6-flash", "gemini-3.5-flash-lite"],
  openai: ["gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna", "gpt-6.3-astra"],
  anthropic: ["claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5"],
  openrouter: ["anthropic/claude-sonnet-5.5", "openai/gpt-6.2-sol", "openrouter/free"],
};

export const PROVIDER_LABELS: Record<Provider, string> = {
  groq: "Groq",
  gemini: "Gemini",
  openai: "OpenAI",
  anthropic: "Anthropic",
  openrouter: "OpenRouter",
};

/** Key prefix hint shown in the (password) key field; never validated client-side. */
export const KEY_PLACEHOLDERS: Record<Provider, string> = {
  groq: "gsk_…",
  gemini: "AIza…",
  openai: "sk-…",
  anthropic: "sk-ant-…",
  openrouter: "sk-or-…",
};

export function formatTime(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}
