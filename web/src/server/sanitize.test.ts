import { describe, expect, it } from "vitest";

import {
  describeApiError,
  pickPullRequest,
  sanitizeBaselineChecks,
  sanitizeArray,
  sanitizeJob,
  sanitizeJobDetail,
  sanitizeJobList,
  sanitizeKey,
  sanitizeRepository,
} from "./sanitize";

const JOB = {
  id: "job-1",
  repo_slug: "acme/client",
  status: "pr_created",
  attempts: 1,
  tokens_used: 3784,
  claim_token: "secret-fencing-token",
  claimed_by: "worker-host-1234",
  lease_expires_at: "2026-12-12T10:05:00Z",
  created_at: "2026-12-12T10:00:00Z",
};

describe("job sanitizer", () => {
  it("strips claim_token and claimed_by and keeps everything else", () => {
    const clean = sanitizeJob(JOB);
    expect(clean).not.toHaveProperty("claim_token");
    expect(clean).not.toHaveProperty("claimed_by");
    expect(clean).not.toHaveProperty("lease_expires_at");
    expect(clean).toMatchObject({ id: "job-1", status: "pr_created", tokens_used: 3784 });
    expect(JOB).toHaveProperty("claim_token"); // input is not mutated
  });

  it("sanitizes every job in a list", () => {
    const list = sanitizeJobList({ jobs: [JOB, { ...JOB, id: "job-2" }], count: 2, next_cursor: "abc" });
    expect(list.count).toBe(2);
    expect(list.next_cursor).toBe("abc");
    for (const job of list.jobs) {
      expect(job).not.toHaveProperty("claim_token");
      expect(job).not.toHaveProperty("claimed_by");
    }
    expect(JSON.stringify(list)).not.toContain("secret-fencing-token");
  });

  it("sanitizes job detail and keeps only PR display fields", () => {
    const detail = sanitizeJobDetail({
      job: JOB,
      events: [
        // Real shape of a job_claimed event: the API's redactor deliberately keeps claim_token.
        {
          id: "e1",
          job_id: "job-1",
          event_type: "job_claimed",
          details: {
            worker_id: "worker-host-1234",
            claim_token: "secret-fencing-token",
            attempt: 2,
            recovered: true,
            previous_claimed_by: "worker-old-99",
            nested: { list: [{ claim_token: "deeper-secret", ok: 1 }], claimed_by: "w" },
          },
          created_at: "2026-12-12T10:00:01Z",
        },
        "garbage",
      ],
      pull_request: { id: "pr1", job_id: "job-1", branch_name: "patchpr/x", github_pr_url: "https://github.com/acme/client/pull/7", pr_number: 7, status: "open" },
    });
    expect(detail.job).not.toHaveProperty("claim_token");
    expect(detail.job).not.toHaveProperty("claimed_by");
    expect(detail.events).toHaveLength(1);
    expect(detail.events[0]).toEqual({
      id: "e1",
      event_type: "job_claimed",
      details: { attempt: 2, recovered: true, nested: { list: [{ ok: 1 }] } },
      created_at: "2026-12-12T10:00:01Z",
    });
    const text = JSON.stringify(detail);
    for (const secret of ["secret-fencing-token", "deeper-secret", "worker-host-1234", "worker-old-99"]) {
      expect(text).not.toContain(secret);
    }
    expect(detail.pull_request).toEqual({ github_pr_url: "https://github.com/acme/client/pull/7", pr_number: 7, branch_name: "patchpr/x", status: "open" });
  });

  it("keeps only known PR statuses and baseline verdicts", () => {
    const pr = { github_pr_url: "https://github.com/a/b/pull/1", pr_number: 1, branch_name: "b" };
    expect(pickPullRequest({ ...pr, status: "draft" })?.status).toBe("draft");
    expect(pickPullRequest({ ...pr, status: "<script>" })?.status).toBe("open");
    expect(pickPullRequest({ ...pr })?.status).toBe("open");
    expect(pickPullRequest({ ...pr, github_pr_url: "javascript:alert(1)", status: "draft" })).toBeNull();
    const detail = sanitizeJobDetail({
      job: {},
      events: [{ id: "e", event_type: "x", created_at: "t", details: { baseline_verdict: "made_up", baseline_summary: "s".repeat(5000), baseline_checks: "nope" } }],
    });
    const details = detail.events[0].details as Record<string, unknown>;
    expect(details).toMatchObject({ baseline_verdict: null, baseline_checks: [] });
    expect(String(details.baseline_summary).length).toBe(1000);
    const big = sanitizeBaselineChecks(Array.from({ length: 50 }, () => ({ status: "passed", output_summary: "o".repeat(10000), duration_seconds: Number.NaN })));
    expect(big).toHaveLength(20);
    expect(String(big[0].output_summary).length).toBe(4000);
    expect(big[0].duration_seconds).toBeNull();
  });

  it("handles malformed payloads without throwing", () => {
    expect(sanitizeJob(null)).toEqual({});
    expect(sanitizeJobList("nope")).toEqual({ jobs: [], count: 0, next_cursor: null });
    expect(sanitizeJobDetail(undefined)).toEqual({ job: {}, events: [], pull_request: null });
    expect(pickPullRequest({ github_pr_url: "" })).toBeNull();
  });
});

describe("repository and key whitelists", () => {
  it("keeps only API-contract fields", () => {
    const repo = sanitizeRepository({
      id: "r1", tenant_id: "t1", full_name: "acme/api", target_repo: "acme/client", spec_path: "openapi.json",
      base_branch: "main", created_at: "x", verification_status: "pending", verification_error: null,
      verification_checked_at: null, installation_id: "123",
    });
    expect(repo).not.toHaveProperty("tenant_id");
    expect(repo).not.toHaveProperty("installation_id");
    expect(repo).toMatchObject({ full_name: "acme/api", verification_status: "pending" });
    expect(repo).toHaveProperty("test_cmd", null); // contract field, null when not saved
    expect(sanitizeRepository({ id: "r2", test_cmd: "pytest -q" })).toMatchObject({ test_cmd: "pytest -q" });
    const key = sanitizeKey({ provider: "groq", last4: "abcd", status: "active", model: null, kek_version: "1",
      created_at: "x", last_verified_at: null, ciphertext: "zzz", dek: "yyy" });
    expect(Object.keys(key ?? {})).toEqual(["provider", "last4", "status", "model", "kek_version", "created_at", "last_verified_at"]);
    expect(sanitizeArray({ not: "an array" }, sanitizeKey)).toBeNull();
    expect(sanitizeArray([null, 1, { provider: "gemini" }], sanitizeKey)).toHaveLength(1);
  });
});

describe("API error messages", () => {
  it("joins FastAPI 422 validation errors into readable text", () => {
    const message = describeApiError(422, {
      detail: [
        { loc: ["body", "full_name"], msg: "Value error, invalid repository slug", type: "value_error" },
        { loc: ["body", "spec_path"], msg: "Field required", type: "missing" },
      ],
    });
    expect(message).toBe("full_name: invalid repository slug; spec_path: Field required");
  });

  it("explains database_busy, rate limits and known codes", () => {
    expect(describeApiError(503, { error: "database_busy" })).toMatch(/busy/);
    expect(describeApiError(429, { detail: "Tenant daily job limit exceeded" })).toMatch(/Rate limit/);
    expect(describeApiError(400, { detail: "provider_key_invalid" })).toMatch(/rejected this API key/);
    expect(describeApiError(409, { detail: "Repository already registered" })).toBe("Repository already registered");
    expect(describeApiError(500, null)).toMatch(/unavailable/);
    expect(describeApiError(500, { detail: "psycopg.OperationalError at /app/db.py line 3" })).not.toMatch(/psycopg|app/);
    expect(describeApiError(400, { detail: "x".repeat(5000) }).length).toBeLessThanOrEqual(301);
  });
});

describe("migration result details", () => {
  it("keeps checks, changes and result fields while stripping nested claim fields", () => {
    const details = {
      outcome: "verified",
      reason: "Verification failed: 1 test failed",
      verification_passed: false,
      targets_found: 3,
      edits_applied_count: 2,
      modified_files: ["src/client.ts", "src/types.ts"],
      checks: [
        {
          name: "test_cmd", status: "failed", command: "npm test", duration_seconds: 12.5,
          output_summary: "FAIL src/client.test.ts\n  expected 200", worker_id: "w-1", claim_token: "tok-a",
        },
      ],
      changes: [
        {
          change_type: "FIELD_REMOVED", method: "get", path: "/users/{id}", summary: "Removed field email",
          requires_review: true, meta: { claimed_by: "w-2", lease_expires_at: "x", keep: 1 },
        },
      ],
      claim_token: "tok-b",
    };
    const detail = sanitizeJobDetail({
      job: { id: "j1", status: "needs_review", claimed_by: "w-3" },
      events: [{ id: "e1", event_type: "job_needs_review", details, created_at: "x" }],
    });
    const text = JSON.stringify(detail);
    expect(text).not.toMatch(/claim_token|claimed_by|worker_id|lease_expires_at|tok-|w-1|w-2|w-3/);
    const out = detail.events[0].details as Record<string, unknown>;
    expect(out.checks).toEqual([
      { name: "test_cmd", status: "failed", command: "npm test", duration_seconds: 12.5,
        output_summary: "FAIL src/client.test.ts\n  expected 200" },
    ]);
    expect(out.changes).toEqual([
      { change_type: "FIELD_REMOVED", method: "get", path: "/users/{id}", summary: "Removed field email",
        requires_review: true, meta: { keep: 1 } },
    ]);
    expect(out).toMatchObject({
      modified_files: ["src/client.ts", "src/types.ts"], edits_applied_count: 2, targets_found: 3,
      reason: "Verification failed: 1 test failed", verification_passed: false,
    });
  });
});
