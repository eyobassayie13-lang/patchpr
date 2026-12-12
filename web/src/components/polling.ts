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
