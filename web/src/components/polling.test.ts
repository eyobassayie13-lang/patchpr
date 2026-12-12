import { describe, expect, it } from "vitest";

import { JOB_POLL_MS, REPO_POLL_MS, jobsPollDelay, reposPollDelay } from "./polling";

const jobs = (...statuses: string[]) => ({ jobs: statuses.map((status) => ({ status })) });
const repos = (...statuses: string[]) => ({ repositories: statuses.map((verification_status) => ({ verification_status })) });

describe("job polling", () => {
  it("polls every 8s while any job is pending, queued or running", () => {
    expect(JOB_POLL_MS).toBe(8000);
    for (const active of ["pending", "queued", "running"]) {
      expect(jobsPollDelay(jobs("failed", active, "pr_created"))).toBe(JOB_POLL_MS);
    }
  });

  it("stops when no active job remains", () => {
    expect(jobsPollDelay(jobs("pr_created", "failed", "needs_review", "no_impact", "no_changes", "verified"))).toBeNull();
    expect(jobsPollDelay(jobs())).toBeNull();
    expect(jobsPollDelay(null)).toBeNull();
  });

  it("stops after the last running job finishes", () => {
    expect(jobsPollDelay(jobs("running"))).toBe(JOB_POLL_MS);
    expect(jobsPollDelay(jobs("pr_created"))).toBeNull();
  });
});

describe("repository polling", () => {
  it("polls every 10s only while a repository is pending verification", () => {
    expect(REPO_POLL_MS).toBe(10000);
    expect(reposPollDelay(repos("verified", "pending"))).toBe(REPO_POLL_MS);
    expect(reposPollDelay(repos("verified", "rejected"))).toBeNull();
    expect(reposPollDelay(repos())).toBeNull();
    expect(reposPollDelay(null)).toBeNull();
  });
});
