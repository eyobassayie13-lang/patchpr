// Route-handler tests: the real BFF handlers run against a mocked upstream fetch.
import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { POST as login } from "@/app/api/auth/login/route";
import { GET as listJobs } from "@/app/api/jobs/route";
import { GET as jobDetail } from "@/app/api/jobs/[jobId]/route";
import { PUT as putKey } from "@/app/api/keys/[provider]/route";
import { GET as me } from "@/app/api/me/route";
import { GET as listRepos } from "@/app/api/repositories/route";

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
  return `${SESSION_COOKIE}=${await sealSession({ tenantId: TENANT.id, apiKey: TENANT_KEY }, SECRET)}`;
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
    expect(await openSession(token, SECRET)).toEqual({ tenantId: TENANT.id, apiKey: TENANT_KEY });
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
    const expired = `${SESSION_COOKIE}=${await sealSession({ tenantId: TENANT.id, apiKey: TENANT_KEY }, SECRET, Math.floor(Date.now() / 1000) - 86_401)}`;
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

  it("sanitizes jobs, enriches only pr_created jobs, and survives a failed lookup", async () => {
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
    expect(body.jobs[0].pull_request).toEqual({ github_pr_url: "https://github.com/acme/client/pull/7", pr_number: 7, branch_name: "patchpr/a" });
    expect(body.jobs[1].pull_request).toBeNull();
    expect(body.jobs[2]).toMatchObject({ pull_request: null, pull_request_error: true });
    expect(fetchMock).toHaveBeenCalledTimes(3); // list + 2 pr_created lookups only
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
