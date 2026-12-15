// Polling decisions, kept pure so they can be unit-tested. Polling exists only to watch work in
// progress: once nothing can change by itself, it stops (saves Neon Free compute hours).

export const JOB_POLL_MS = 8_000;
export const REPO_POLL_MS = 10_000;

const ACTIVE_JOB_STATUSES = new Set(["pending", "queued", "running"]);

export function isActiveJob(status: string): boolean {
  return ACTIVE_JOB_STATUSES.has(status);
}

/** Next poll delay for the jobs list, or null to stop polling. */
export function jobsPollDelay(data: { jobs: { status: string }[] } | null): number | null {
  return data?.jobs.some((job) => isActiveJob(job.status)) ? JOB_POLL_MS : null;
}

/** Next poll delay for repositories, or null to stop polling. */
export function reposPollDelay(data: { repositories: { verification_status: string }[] } | null): number | null {
  return data?.repositories.some((repo) => repo.verification_status === "pending") ? REPO_POLL_MS : null;
}

export const API_SOURCE_POLL_MS = 10_000;
/** How long "Poll now" keeps refreshing while waiting for the worker (it checks every ~30s). */
export const POLL_NOW_WATCH_MS = 180_000;

/** A "Poll now" click being watched: refresh until last_polled_at moves or the deadline passes. */
export interface PollWatch {
  sourceId: string;
  lastPolledAt: string | null; // the value when the poll was requested
  until: number; // epoch ms
}

interface SourceStatus {
  id: string;
  verification_status: string;
  last_polled_at: string | null;
  targets: { verification_status: string }[];
}

/** True while the watched source has not been polled since the request and time remains. */
export function isWatchActive(data: { sources: SourceStatus[] } | null, watch: PollWatch | null, now = Date.now()): boolean {
  if (!watch || now >= watch.until) return false;
  const source = data?.sources.find((s) => s.id === watch.sourceId);
  return source !== undefined && source.last_polled_at === watch.lastPolledAt;
}

/**
 * Next refresh for API sources, or null to stop: every 10s while any source or subscribed client
 * repository awaits verification, or while a "Poll now" request is being watched. Idle -> null.
 */
export function apiSourcesPollDelay(
  data: { sources: SourceStatus[] } | null,
  watch: PollWatch | null = null,
  now = Date.now(),
): number | null {
  if (!data) return null;
  const pending = data.sources.some(
    (s) => s.verification_status === "pending" || s.targets.some((t) => t.verification_status === "pending"),
  );
  return pending || isWatchActive(data, watch, now) ? API_SOURCE_POLL_MS : null;
}
