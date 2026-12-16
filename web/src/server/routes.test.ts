// Route-handler tests: the real BFF handlers run against a mocked upstream fetch.
import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { POST as login } from "@/app/api/auth/login/route";
import { GET as listJobs } from "@/app/api/jobs/route";
import { GET as jobDetail } from "@/app/api/jobs/[jobId]/route";
import { POST as cancelJob } from "@/app/api/jobs/[jobId]/cancel/route";
import { DELETE as deleteKey, PUT as putKey } from "@/app/api/keys/[provider]/route";
import { GET as me } from "@/app/api/me/route";
import { PATCH as patchRepo } from "@/app/api/repositories/[repoId]/route";
import { GET as listRepos, POST as addRepo } from "@/app/api/repositories/route";

import { loginLimiter } from "./rate-limit";
import { SESSION_COOKIE, openSession, sealSession } from "./session";

const SECRET = "route-test-secret-0123456789abcdef-0123456789ab"; // fake
const TENANT_KEY = "ppr_tnt_" + "K".repeat(40); // fake
const TENANT = {
  id: "6b1d9c1e-0000-4000-8000-000000000001",
  name: "Acme",
  slug: "acme",
  github_installation_id: "12345",
  daily_job_limit: 20,
  max_tokens_per_job: 50000,
  created_at: "2026-12-01T00:00:00Z",
};
const ORIGIN = "http://localhost:3000";

let fetchMock: ReturnType<typeof vi.fn>;

function reply(status: number, body: unknown, raw = false) {
  return new Response(raw ? String(body) : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

async function sessionCookie() {
  return `${SESSION_COOKIE}=${await sealSession({ authType: "tenant_key", token: TENANT_KEY, tenantId: TENANT.id }, SECRET)}`;
}

async function req(path: string, init: { method?: string; body?: unknown; cookie?: string; origin?: string | null; ip?: string } = {}) {
  const headers: Record<string, string> = { "x-forwarded-for": init.ip ?? "203.0.113.1" };
  if (init.cookie) headers.cookie = init.cookie;
  if (init.origin !== null && init.method && init.method !== "GET") headers.origin = init.origin ?? ORIGIN;
  if (init.body !== undefined) headers["content-type"] = "application/json";
  return new NextRequest(`${ORIGIN}${path}`, {
    method: init.method ?? "GET",
    headers,
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
  });
}

const params = <T,>(value: T) => ({ params: Promise.resolve(value) });

beforeEach(() => {
  vi.stubEnv("SESSION_SECRET", SECRET);
  vi.stubEnv("PATCHPR_API_URL", "https://api.example.test");
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("POST /api/auth/login", () => {
  it("never returns or logs the submitted key, and seals it only inside the encrypted cookie", async () => {
    // Even if the API echoed a key back, the BFF returns only the 7 profile fields.
    fetchMock.mockResolvedValue(reply(200, { ...TENANT, api_key: TENANT_KEY, api_key_hash: "h" }));
    const response = await login(await req("/api/auth/login", { method: "POST", body: { apiKey: TENANT_KEY }, ip: "10.0.0.1" }));
    expect(response.status).toBe(200);
    const text = await response.text();
    expect(text).not.toContain(TENANT_KEY);
    expect(text).not.toContain("api_key");
    expect(JSON.parse(text)).toEqual({ tenant: TENANT });
    const setCookie = response.headers.get("set-cookie") ?? "";
    expect(setCookie).not.toContain(TENANT_KEY);
    expect(setCookie).toMatch(/HttpOnly/i);
    expect(setCookie).toMatch(/SameSite=lax/i);
    expect(setCookie).toMatch(/Max-Age=86400/);
    const token = /patchpr_session=([^;]+)/.exec(setCookie)?.[1];
    expect(await openSession(token, SECRET)).toEqual({ authType: "tenant_key", token: TENANT_KEY, tenantId: TENANT.id });
    // The key went upstream only as a Bearer header.
    const [, init] = fetchMock.mock.calls[0];
    expect(init.headers.Authorization).toBe(`Bearer ${TENANT_KEY}`);
    for (const call of (console.error as unknown as ReturnType<typeof vi.fn>).mock.calls) {
      expect(JSON.stringify(call)).not.toContain(TENANT_KEY);
    }
  });

  it("does not echo a rejected key", async () => {
    fetchMock.mockResolvedValue(reply(401, { detail: "Invalid Bearer token" }));
    const response = await login(await req("/api/auth/login", { method: "POST", body: { apiKey: TENANT_KEY }, ip: "10.0.0.2" }));
    expect(response.status).toBe(401);
    expect(await response.text()).not.toContain(TENANT_KEY);
    expect(response.headers.get("set-cookie") ?? "").not.toContain(TENANT_KEY);
  });

  it("refuses non-tenant keys without calling the API", async () => {
    const response = await login(await req("/api/auth/login", { method: "POST", body: { apiKey: "admin-key-123456789" }, ip: "10.0.0.3" }));
    expect(response.status).toBe(400);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("refuses cross-site and Origin-less sign-in", async () => {
    for (const origin of ["https://evil.example", null]) {
      const response = await login(await req("/api/auth/login", { method: "POST", body: { apiKey: TENANT_KEY }, origin, ip: "10.0.0.4" }));
      expect(response.status).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rate-limits repeated attempts from one client", async () => {
    fetchMock.mockImplementation(async () => reply(401, { detail: "Invalid Bearer token" })); // fresh body per call
    const statuses: number[] = [];
    for (let i = 0; i < 12; i++) {
      const response = await login(await req("/api/auth/login", { method: "POST", body: { apiKey: TENANT_KEY }, ip: "10.9.9.9" }));
      statuses.push(response.status);
      if (response.status === 429) expect(Number(response.headers.get("retry-after"))).toBeGreaterThan(0);
    }
    expect(statuses.slice(0, 10).every((s) => s === 401)).toBe(true);
    expect(statuses.slice(10)).toEqual([429, 429]);
    expect(fetchMock).toHaveBeenCalledTimes(10);
    expect(loginLimiter.check("10.9.9.10").allowed).toBe(true); // a different client is unaffected
  });
});

describe("session-protected routes", () => {
  it("rejects missing, tampered and expired cookies with 401 and a cleared cookie, without calling the API", async () => {
    const valid = await sessionCookie();
    const tampered = valid.slice(0, -3) + (valid.endsWith("AAA") ? "BBB" : "AAA");
    const expired = `${SESSION_COOKIE}=${await sealSession({ authType: "tenant_key", token: TENANT_KEY, tenantId: TENANT.id }, SECRET, Math.floor(Date.now() / 1000) - 86_401)}`;
    for (const cookie of [undefined, tampered, expired, `${SESSION_COOKIE}=v1.garbage.garbage`]) {
      const response = await me(await req("/api/me", { cookie }));
      expect(response.status).toBe(401);
      expect(response.headers.get("set-cookie") ?? "").toMatch(/patchpr_session=;.*Max-Age=0/i);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("logs the browser out when the API answers 401 (key revoked or tenant deleted)", async () => {
    fetchMock.mockResolvedValue(reply(401, { detail: "Invalid Bearer token" }));
    const response = await listRepos(await req("/api/repositories", { cookie: await sessionCookie() }));
    expect(response.status).toBe(401);
    expect(response.headers.get("set-cookie") ?? "").toMatch(/patchpr_session=;.*Max-Age=0/i);
  });

  it("refuses a cross-site mutation even with a valid session cookie", async () => {
    const response = await putKey(
      await req("/api/keys/groq", { method: "PUT", body: { api_key: "gsk_fake" }, cookie: await sessionCookie(), origin: "https://evil.example" }),
      params({ provider: "groq" }),
    );
    expect(response.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("maps an upstream timeout to 504", async () => {
    fetchMock.mockRejectedValue(new DOMException("The operation was aborted due to timeout", "TimeoutError"));
    const response = await me(await req("/api/me", { cookie: await sessionCookie() }));
    expect(response.status).toBe(504);
    expect((await response.json()).error).toMatch(/did not respond in time/);
  });

  it("maps a network failure to 502 without leaking details", async () => {
    fetchMock.mockRejectedValue(new TypeError("fetch failed: getaddrinfo ENOTFOUND internal-host.local"));
    const response = await me(await req("/api/me", { cookie: await sessionCookie() }));
    expect(response.status).toBe(502);
    expect(await response.text()).not.toMatch(/ENOTFOUND|internal-host/);
  });

  it("maps upstream 5xx to 502 and database_busy to a retryable 503", async () => {
    fetchMock.mockResolvedValueOnce(reply(500, { detail: "Traceback (most recent call last): secret internals" }));
    const crash = await listRepos(await req("/api/repositories", { cookie: await sessionCookie() }));
    expect(crash.status).toBe(502);
    expect(await crash.text()).not.toMatch(/Traceback|internals/);

    fetchMock.mockResolvedValueOnce(reply(503, { error: "database_busy" }));
    const busy = await listRepos(await req("/api/repositories", { cookie: await sessionCookie() }));
    expect(busy.status).toBe(503);
    expect(busy.headers.get("retry-after")).toBe("5");
  });

  it("maps malformed JSON and unexpected 2xx shapes to 502", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, "<html>proxy error</html>", true));
    expect((await me(await req("/api/me", { cookie: await sessionCookie() }))).status).toBe(502);
    fetchMock.mockResolvedValueOnce(reply(200, { unexpected: true }));
    expect((await listRepos(await req("/api/repositories", { cookie: await sessionCookie() }))).status).toBe(502);
    fetchMock.mockResolvedValueOnce(reply(200, [1, 2]));
    expect((await listJobs(await req("/api/jobs", { cookie: await sessionCookie() }))).status).toBe(502);
  });
});

describe("GET /api/jobs", () => {
  const job = (id: string, status: string) => ({
    id, repo_slug: "acme/client", status, attempts: 1, tokens_used: 10,
    claimed_by: "worker-1", claim_token: "tok-" + id, lease_expires_at: null,
    created_at: "2026-12-12T10:00:00Z", updated_at: "2026-12-12T10:00:00Z",
  });

  it("sanitizes jobs, enriches only pr_created/needs_review jobs, and survives a failed lookup", async () => {
    fetchMock.mockImplementation(async (url: string) => {
      if (url.includes("/jobs?")) {
        expect(url).toContain("limit=25"); // bounded history by default
        return reply(200, { jobs: [job("a", "pr_created"), job("b", "failed"), job("c", "pr_created"), job("d", "running")], count: 4, next_cursor: null });
      }
      if (url.endsWith("/jobs/a")) {
        return reply(200, { job: job("a", "pr_created"), events: [], pull_request: { github_pr_url: "https://github.com/acme/client/pull/7", pr_number: 7, branch_name: "patchpr/a" } });
      }
      if (url.endsWith("/jobs/c")) throw new DOMException("timeout", "TimeoutError");
      throw new Error(`unexpected upstream call ${url}`);
    });
    const response = await listJobs(await req("/api/jobs", { cookie: await sessionCookie() }));
    expect(response.status).toBe(200);
    const text = await response.text();
    expect(text).not.toMatch(/claim_token|claimed_by|lease_expires_at|tok-|worker-1/);
    const body = JSON.parse(text);
    expect(body.jobs.map((j: { id: string }) => j.id)).toEqual(["a", "b", "c", "d"]);
    expect(body.jobs[0].pull_request).toEqual({ github_pr_url: "https://github.com/acme/client/pull/7", pr_number: 7, branch_name: "patchpr/a", status: "open" });
    expect(body.jobs[1].pull_request).toBeNull();
    expect(body.jobs[2]).toMatchObject({ pull_request: null, pull_request_error: true });
    expect(fetchMock).toHaveBeenCalledTimes(3); // list + 2 pr_created lookups only
  });

  it("enriches needs_review jobs with their draft PR, and tolerates needs_review jobs without one", async () => {
    fetchMock.mockImplementation(async (url: string) => {
      if (url.includes("/jobs?")) {
        return reply(200, { jobs: [job("n1", "needs_review"), job("n2", "needs_review"), job("n3", "needs_review"), job("q", "queued")], count: 4, next_cursor: null });
      }
      if (url.endsWith("/jobs/n1")) {
        return reply(200, {
          job: job("n1", "needs_review"),
          events: [],
          pull_request: { id: "pr-internal", job_id: "n1", branch_name: "patchpr/draft-1234", github_pr_url: "https://github.com/acme/client/pull/9", pr_number: 9, status: "draft", claim_token: "tok-pr" },
        });
      }
      if (url.endsWith("/jobs/n2")) return reply(200, { job: job("n2", "needs_review"), events: [], pull_request: null });
      if (url.endsWith("/jobs/n3")) return reply(500, { detail: "boom" });
      throw new Error(`unexpected upstream call ${url}`);
    });
    const response = await listJobs(await req("/api/jobs", { cookie: await sessionCookie() }));
    expect(response.status).toBe(200);
    const text = await response.text();
    expect(text).not.toMatch(/claim_token|claimed_by|tok-|worker-1|pr-internal/);
    const body = JSON.parse(text);
    expect(body.jobs[0].pull_request).toEqual({ github_pr_url: "https://github.com/acme/client/pull/9", pr_number: 9, branch_name: "patchpr/draft-1234", status: "draft" });
    expect(body.jobs[1].pull_request).toBeNull();
    expect(body.jobs[1]).not.toHaveProperty("pull_request_error");
    expect(body.jobs[2]).toMatchObject({ pull_request: null, pull_request_error: true });
    expect(body.jobs[3].pull_request).toBeNull();
    expect(fetchMock).toHaveBeenCalledTimes(4); // list + 3 needs_review lookups; queued is not looked up
  });

  it("caps concurrent PR lookups at 4 for a page of needs_review jobs", async () => {
    let inFlight = 0;
    let peak = 0;
    const ids = Array.from({ length: 10 }, (_, i) => `n${i}`);
    fetchMock.mockImplementation(async (url: string) => {
      if (url.includes("/jobs?")) return reply(200, { jobs: ids.map((id) => job(id, "needs_review")), count: 10, next_cursor: null });
      inFlight++;
      peak = Math.max(peak, inFlight);
      await new Promise((resolve) => setTimeout(resolve, 5));
      inFlight--;
      return reply(200, { job: {}, events: [], pull_request: null });
    });
    const response = await listJobs(await req("/api/jobs", { cookie: await sessionCookie() }));
    expect(response.status).toBe(200);
    expect(peak).toBeLessThanOrEqual(4);
    expect(fetchMock).toHaveBeenCalledTimes(11);
  });

  it("shapes baseline proof fields in job detail events", async () => {
    fetchMock.mockResolvedValue(reply(200, {
      job: job("a", "needs_review"),
      events: [{
        id: "e", job_id: "a", event_type: "job_needs_review", created_at: "t",
        details: {
          baseline_verdict: "still_failing",
          baseline_summary: "Pre-patch: 1 of 1 check(s) already failed",
          baseline_checks: [
            { name: ".", status: "failed", command: "pytest -q", duration_seconds: 1.5, output_summary: "E assert False", claim_token: "tok-deep", extra: "dropped" },
            { name: "x", status: "exploded", command: "rm -rf /" },
            "garbage",
          ],
        },
      }],
      pull_request: { branch_name: "patchpr/draft-1", github_pr_url: "https://github.com/acme/client/pull/9", pr_number: 9, status: "draft" },
    }));
    const response = await jobDetail(await req("/api/jobs/a", { cookie: await sessionCookie() }), params({ jobId: "a" }));
    const body = JSON.parse(await response.text());
    expect(body.pull_request.status).toBe("draft");
    expect(body.events[0].details.baseline_verdict).toBe("still_failing");
    expect(body.events[0].details.baseline_checks).toEqual([
      { name: ".", status: "failed", command: "pytest -q", duration_seconds: 1.5, output_summary: "E assert False" },
    ]);
  });

  it("strips claim fields from job detail events", async () => {
    fetchMock.mockResolvedValue(reply(200, {
      job: job("a", "running"),
      events: [{ id: "e", job_id: "a", event_type: "job_claimed", details: { worker_id: "w9", claim_token: "tok-x", attempt: 1 }, created_at: "t" }],
      pull_request: null,
    }));
    const response = await jobDetail(await req("/api/jobs/a", { cookie: await sessionCookie() }), params({ jobId: "a" }));
    expect(response.status).toBe(200);
    const text = await response.text();
    expect(text).not.toMatch(/claim_token|worker_id|tok-|w9|claimed_by/);
    expect(JSON.parse(text).events[0].details).toEqual({ attempt: 1 });
  });
});

describe("POST /api/jobs/[jobId]/cancel", () => {
  const JOB = "8f0c2a4e-0000-4000-8000-000000000002";

  it("cancels via the API and returns the job without claim fields", async () => {
    fetchMock.mockResolvedValue(reply(200, { id: JOB, status: "cancelled", claimed_by: null, claim_token: null, lease_expires_at: null }));
    const response = await cancelJob(await req(`/api/jobs/${JOB}/cancel`, { method: "POST", cookie: await sessionCookie() }), params({ jobId: JOB }));
    expect(response.status).toBe(200);
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe(`https://api.example.test/jobs/${JOB}/cancel`);
    expect(init.method).toBe("POST");
    const body = await response.json();
    expect(body).toEqual({ job: { id: JOB, status: "cancelled" } });
  });

  it("refuses cross-site and Origin-less requests without calling the API", async () => {
    const cookie = await sessionCookie();
    for (const origin of ["https://evil.example", null]) {
      const response = await cancelJob(await req(`/api/jobs/${JOB}/cancel`, { method: "POST", cookie, origin }), params({ jobId: JOB }));
      expect(response.status).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("requires a session and logs out when the API answers 401", async () => {
    const anonymous = await cancelJob(await req(`/api/jobs/${JOB}/cancel`, { method: "POST" }), params({ jobId: JOB }));
    expect(anonymous.status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
    fetchMock.mockResolvedValue(reply(401, { detail: "Invalid API key" }));
    const revoked = await cancelJob(await req(`/api/jobs/${JOB}/cancel`, { method: "POST", cookie: await sessionCookie() }), params({ jobId: JOB }));
    expect(revoked.status).toBe(401);
    expect(revoked.headers.get("set-cookie")).toMatch(/patchpr_session=;/);
  });

  it("passes the 409 conflict message through and rejects unsafe ids", async () => {
    fetchMock.mockResolvedValue(reply(409, { detail: "Only pending or queued jobs can be cancelled." }));
    const conflict = await cancelJob(await req(`/api/jobs/${JOB}/cancel`, { method: "POST", cookie: await sessionCookie() }), params({ jobId: JOB }));
    expect(conflict.status).toBe(409);
    expect(await conflict.json()).toEqual({ error: "Only pending or queued jobs can be cancelled." });
    const bad = await cancelJob(await req("/api/jobs/x/cancel", { method: "POST", cookie: await sessionCookie() }), params({ jobId: "../tenants" }));
    expect(bad.status).toBe(400);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe("PATCH /api/repositories/[repoId]", () => {
  const REPO = "1c9e4b2a-0000-4000-8000-000000000003";
  const ROW = {
    id: REPO, tenant_id: TENANT.id, full_name: "acme/api", target_repo: "acme/client", spec_path: "openapi.json",
    base_branch: "main", created_at: "x", verification_status: "verified", verification_error: null,
    verification_checked_at: null, test_cmd: "npm test",
  };

  it("forwards only test_cmd (trimmed, blank as null) and returns the whitelisted repository", async () => {
    fetchMock.mockImplementation(async () => reply(200, ROW));
    const cookie = await sessionCookie();
    const response = await patchRepo(
      await req(`/api/repositories/${REPO}`, { method: "PATCH", cookie, body: { test_cmd: "  npm test ", full_name: "evil/x", target_repo: "evil/y" } }),
      params({ repoId: REPO }),
    );
    expect(response.status).toBe(200);
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe(`https://api.example.test/tenants/${TENANT.id}/repositories/${REPO}`);
    expect(init.method).toBe("PATCH");
    expect(JSON.parse(init.body)).toEqual({ test_cmd: "npm test" });
    const body = await response.json();
    expect(body.repository).toMatchObject({ id: REPO, test_cmd: "npm test" });
    expect(body.repository).not.toHaveProperty("tenant_id");

    await patchRepo(await req(`/api/repositories/${REPO}`, { method: "PATCH", cookie, body: { test_cmd: "   " } }), params({ repoId: REPO }));
    expect(JSON.parse(fetchMock.mock.calls[1][1].body)).toEqual({ test_cmd: null });
    const invalid = await patchRepo(await req(`/api/repositories/${REPO}`, { method: "PATCH", cookie, body: { test_cmd: 5 } }), params({ repoId: REPO }));
    expect(invalid.status).toBe(400);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("refuses cross-site requests and logs out on upstream 401", async () => {
    const cookie = await sessionCookie();
    const crossSite = await patchRepo(
      await req(`/api/repositories/${REPO}`, { method: "PATCH", cookie, origin: "https://evil.example", body: { test_cmd: "pytest" } }),
      params({ repoId: REPO }),
    );
    expect(crossSite.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
    fetchMock.mockResolvedValue(reply(401, { detail: "Invalid API key" }));
    const revoked = await patchRepo(await req(`/api/repositories/${REPO}`, { method: "PATCH", cookie, body: { test_cmd: "pytest" } }), params({ repoId: REPO }));
    expect(revoked.status).toBe(401);
    expect(revoked.headers.get("set-cookie")).toMatch(/patchpr_session=;/);
  });

  it("formats 422 validation errors and passes 404 through", async () => {
    fetchMock.mockResolvedValueOnce(reply(422, {
      detail: [{ loc: ["body", "test_cmd"], msg: "Value error, Disallowed shell metacharacter in verification command: 'pytest; id'", type: "value_error" }],
    }));
    const cookie = await sessionCookie();
    const invalid = await patchRepo(await req(`/api/repositories/${REPO}`, { method: "PATCH", cookie, body: { test_cmd: "pytest; id" } }), params({ repoId: REPO }));
    expect(invalid.status).toBe(422);
    expect(await invalid.json()).toEqual({ error: "test_cmd: Disallowed shell metacharacter in verification command: 'pytest; id'" });
    fetchMock.mockResolvedValueOnce(reply(404, { detail: "Repository not found for tenant" }));
    const missing = await patchRepo(await req(`/api/repositories/${REPO}`, { method: "PATCH", cookie, body: { test_cmd: "pytest" } }), params({ repoId: REPO }));
    expect(missing.status).toBe(404);
  });
});

describe("POST /api/repositories", () => {
  it("forwards an optional test_cmd with the registration", async () => {
    fetchMock.mockResolvedValue(reply(202, { id: "r1", full_name: "acme/api", test_cmd: "pytest -q", tenant_id: "t" }));
    const response = await addRepo(await req("/api/repositories", {
      method: "POST", cookie: await sessionCookie(), body: { full_name: "acme/api", test_cmd: " pytest -q ", tenant_id: "other" },
    }));
    expect(response.status).toBe(202);
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ full_name: "acme/api", test_cmd: "pytest -q" });
    expect((await response.json()).repository).toMatchObject({ test_cmd: "pytest -q" });
  });
});

describe("PUT/DELETE /api/keys/[provider] for the hosted providers", () => {
  const CASES = [
    { provider: "openai", key: "sk-proj-" + "F".repeat(40), model: "gpt-6.2-sol" },
    { provider: "anthropic", key: "sk-ant-api03-" + "F".repeat(40), model: "claude-sonnet-5-5" },
    { provider: "openrouter", key: "sk-or-v1-" + "f".repeat(64), model: "anthropic/claude-sonnet-5.5" },
  ] as const;
  const META = { last4: "FFFF", status: "active", kek_version: "1", created_at: "x", last_verified_at: "x" };

  for (const { provider, key, model } of CASES) {
    it(`saves a ${provider} key without echoing it, and deletes it`, async () => {
      fetchMock.mockImplementation(async (_url: unknown, init: { method?: string }) =>
        init.method === "DELETE"
          ? reply(200, { deleted: true, provider })
          : reply(200, { provider, model, ...META, api_key: key, ciphertext: "c" }));
      const cookie = await sessionCookie();
      const saved = await putKey(
        await req(`/api/keys/${provider}`, { method: "PUT", cookie, body: { api_key: ` ${key} `, model, extra: "x" } }),
        params({ provider }),
      );
      expect(saved.status).toBe(200);
      const [url, init] = fetchMock.mock.calls[0];
      expect(String(url)).toBe(`https://api.example.test/tenants/${TENANT.id}/keys/${provider}`);
      expect(init.method).toBe("PUT");
      expect(JSON.parse(init.body)).toEqual({ api_key: key, model });
      const text = await saved.text();
      expect(text).not.toContain(key);
      expect(text).not.toMatch(/api_key|ciphertext/);
      expect(JSON.parse(text).key).toMatchObject({ provider, model, last4: "FFFF" });

      const deleted = await deleteKey(await req(`/api/keys/${provider}`, { method: "DELETE", cookie }), params({ provider }));
      expect(deleted.status).toBe(200);
      expect(await deleted.json()).toEqual({ deleted: true, provider });
      expect(fetchMock.mock.calls[1][1].method).toBe("DELETE");
    });
  }

  it("rejects unknown providers without calling the API", async () => {
    const cookie = await sessionCookie();
    for (const provider of ["foo", "OpenAI", "anthropic/../tenants", ""]) {
      const put = await putKey(await req(`/api/keys/x`, { method: "PUT", cookie, body: { api_key: "k" } }), params({ provider }));
      expect(put.status).toBe(400);
      expect((await put.json()).error).toBe("Provider must be one of: groq, gemini, openai, anthropic, openrouter.");
      const del = await deleteKey(await req(`/api/keys/x`, { method: "DELETE", cookie }), params({ provider }));
      expect(del.status).toBe(400);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("refuses cross-site and Origin-less key changes", async () => {
    const cookie = await sessionCookie();
    for (const origin of ["https://evil.example", null]) {
      const put = await putKey(
        await req("/api/keys/anthropic", { method: "PUT", cookie, origin, body: { api_key: CASES[1].key } }),
        params({ provider: "anthropic" }),
      );
      expect(put.status).toBe(403);
      const del = await deleteKey(await req("/api/keys/openrouter", { method: "DELETE", cookie, origin }), params({ provider: "openrouter" }));
      expect(del.status).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("logs out on upstream 401 and passes provider_key_invalid / disallowed-model errors through", async () => {
    const cookie = await sessionCookie();
    fetchMock.mockResolvedValueOnce(reply(401, { detail: "Invalid API key" }));
    const revoked = await deleteKey(await req("/api/keys/openai", { method: "DELETE", cookie }), params({ provider: "openai" }));
    expect(revoked.status).toBe(401);
    expect(revoked.headers.get("set-cookie")).toMatch(/patchpr_session=;/);

    fetchMock.mockResolvedValueOnce(reply(400, { detail: "provider_key_invalid" }));
    const invalid = await putKey(
      await req("/api/keys/openai", { method: "PUT", cookie, body: { api_key: CASES[0].key } }),
      params({ provider: "openai" }),
    );
    expect(invalid.status).toBe(400);
    const invalidText = await invalid.text();
    expect(invalidText).not.toContain(CASES[0].key);
    expect(JSON.parse(invalidText).error).toBe("The provider rejected this API key. Check it and try again.");

    fetchMock.mockResolvedValueOnce(reply(422, { detail: "Model 'gpt-4' is not allowed for provider 'openai'" }));
    const badModel = await putKey(
      await req("/api/keys/openai", { method: "PUT", cookie, body: { api_key: CASES[0].key, model: "gpt-4" } }),
      params({ provider: "openai" }),
    );
    expect(badModel.status).toBe(422);
    expect((await badModel.json()).error).toBe("Model 'gpt-4' is not allowed for provider 'openai'");
  });
});
