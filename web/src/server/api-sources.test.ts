// /api/api-sources BFF routes against a mocked upstream fetch, the body builders, and the
// API-sources polling helper. All keys and secrets are fake.
import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DELETE as deleteSource } from "@/app/api/api-sources/[sourceId]/route";
import { POST as pollSource } from "@/app/api/api-sources/[sourceId]/poll/route";
import { DELETE as deleteTarget, PATCH as patchTarget } from "@/app/api/api-sources/[sourceId]/targets/[targetId]/route";
import { POST as addTarget } from "@/app/api/api-sources/[sourceId]/targets/route";
import { GET as listSources, POST as createSource } from "@/app/api/api-sources/route";
import { API_SOURCE_POLL_MS, POLL_NOW_WATCH_MS, apiSourcesPollDelay, isWatchActive } from "@/components/polling";

import { buildCreateSourceBody, buildTargetPatchBody, sanitizeSourceList } from "./api-sources";
import { SESSION_COOKIE, sealSession } from "./session";

const SECRET = "api-sources-test-secret-0123456789abcdef-01234"; // fake
const TENANT_KEY = "ppr_tnt_" + "S".repeat(40); // fake
const SESSION_TOKEN = "ppr_ses_" + "T".repeat(40); // fake
const TENANT_ID = "6b1d9c1e-0000-4000-8000-0000000000aa";
const SOURCE_ID = "5a0c7f00-0000-4000-8000-000000000001";
const TARGET_ID = "7b0c7f00-0000-4000-8000-000000000002";
const ORIGIN = "http://localhost:3000";
const API = "https://api.example.test";

const TARGET = {
  id: TARGET_ID,
  tenant_id: TENANT_ID,
  api_source_id: SOURCE_ID,
  target_repo: "acme/client-web",
  base_branch: "main",
  test_cmd: "npm test",
  verification_status: "verified",
  verification_error: null,
  verification_checked_at: "2026-12-14T10:00:00Z",
  created_at: "2026-12-14T09:00:00Z",
};
const SOURCE = {
  id: SOURCE_ID,
  tenant_id: TENANT_ID,
  name: "Payments API",
  source_type: "hosted_url",
  repo_full_name: null,
  spec_path: null,
  base_branch: null,
  verification_status: "verified",
  verification_error: null,
  verification_checked_at: null,
  spec_url: "https://specs.example.com/openapi.json",
  poll_interval_minutes: 60,
  last_spec_sha256: "a".repeat(64),
  last_polled_at: "2026-12-14T10:05:00Z",
  last_poll_error: null,
  poll_requested_at: null,
  created_at: "2026-12-14T09:00:00Z",
  updated_at: "2026-12-14T10:05:00Z",
  targets: [TARGET],
};

let fetchMock: ReturnType<typeof vi.fn>;

function reply(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

async function cookie(kind: "tenant_key" | "oauth" = "tenant_key", tenantId: string | null = TENANT_ID) {
  const session =
    kind === "tenant_key"
      ? { authType: "tenant_key" as const, token: TENANT_KEY, tenantId: TENANT_ID }
      : { authType: "oauth" as const, token: SESSION_TOKEN, tenantId, githubLogin: "alice" };
  return `${SESSION_COOKIE}=${await sealSession(session, SECRET)}`;
}

async function req(path: string, init: { method?: string; body?: unknown; cookie?: string; origin?: string | null } = {}) {
  const headers: Record<string, string> = {};
  if (init.cookie) headers.cookie = init.cookie;
  if (init.origin !== null && init.method && init.method !== "GET") headers.origin = init.origin ?? ORIGIN;
  if (init.body !== undefined) headers["content-type"] = "application/json";
  return new NextRequest(`${ORIGIN}${path}`, {
    method: init.method ?? "GET",
    headers,
    body: init.body !== undefined ? (typeof init.body === "string" ? init.body : JSON.stringify(init.body)) : undefined,
  });
}

const sourceParams = { params: Promise.resolve({ sourceId: SOURCE_ID }) };
const targetParams = { params: Promise.resolve({ sourceId: SOURCE_ID, targetId: TARGET_ID }) };

/** Every new route, as [label, call(request)] with its method and path. */
const ROUTES = [
  { label: "GET list", method: "GET", path: "/api/api-sources", call: (r: NextRequest) => listSources(r) },
  { label: "POST create", method: "POST", path: "/api/api-sources", body: { source_type: "hosted_url", spec_url: SOURCE.spec_url }, call: (r: NextRequest) => createSource(r) },
  { label: "DELETE source", method: "DELETE", path: `/api/api-sources/${SOURCE_ID}`, call: (r: NextRequest) => deleteSource(r, sourceParams) },
  { label: "POST poll", method: "POST", path: `/api/api-sources/${SOURCE_ID}/poll`, call: (r: NextRequest) => pollSource(r, sourceParams) },
  { label: "POST target", method: "POST", path: `/api/api-sources/${SOURCE_ID}/targets`, body: { target_repo: "acme/client-web" }, call: (r: NextRequest) => addTarget(r, sourceParams) },
  { label: "PATCH target", method: "PATCH", path: `/api/api-sources/${SOURCE_ID}/targets/${TARGET_ID}`, body: { test_cmd: "pytest" }, call: (r: NextRequest) => patchTarget(r, targetParams) },
  { label: "DELETE target", method: "DELETE", path: `/api/api-sources/${SOURCE_ID}/targets/${TARGET_ID}`, call: (r: NextRequest) => deleteTarget(r, targetParams) },
] as const;
const MUTATIONS = ROUTES.filter((r) => r.method !== "GET");

function upstreamCall(index = 0): { url: string; method: string; body: unknown; auth: string } {
  const [url, init] = fetchMock.mock.calls[index];
  return { url, method: init.method, body: init.body ? JSON.parse(init.body) : undefined, auth: init.headers.Authorization };
}

beforeEach(() => {
  vi.stubEnv("SESSION_SECRET", SECRET);
  vi.stubEnv("PATCHPR_API_URL", API);
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("/api/api-sources security (all 7 routes)", () => {
  it("refuses cross-site and Origin-less mutations without calling the API", async () => {
    for (const route of MUTATIONS) {
      for (const origin of ["https://evil.example", "null", null]) {
        const response = await route.call(
          await req(route.path, { method: route.method, body: "body" in route ? route.body : undefined, cookie: await cookie(), origin }),
        );
        expect(response.status, `${route.label} origin=${origin}`).toBe(403);
      }
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("requires a session: 401, cleared cookie, no upstream call, no-store", async () => {
    for (const route of ROUTES) {
      const response = await route.call(await req(route.path, { method: route.method, body: "body" in route ? route.body : undefined }));
      expect(response.status, route.label).toBe(401);
      expect(response.headers.get("set-cookie") ?? "").toMatch(/patchpr_session=;.*Max-Age=0/i);
      expect(response.headers.get("cache-control")).toBe("no-store");
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("requires a linked installation (tenantId) for GitHub sign-ins", async () => {
    for (const route of ROUTES) {
      const response = await route.call(
        await req(route.path, { method: route.method, body: "body" in route ? route.body : undefined, cookie: await cookie("oauth", null) }),
      );
      expect(response.status, route.label).toBe(409);
      expect((await response.json()).code).toBe("installation_required");
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("logs the browser out when the API answers 401", async () => {
    for (const route of ROUTES) {
      fetchMock.mockResolvedValueOnce(reply(401, { detail: "Invalid Bearer token" }));
      const response = await route.call(
        await req(route.path, { method: route.method, body: "body" in route ? route.body : undefined, cookie: await cookie() }),
      );
      expect(response.status, route.label).toBe(401);
      expect(response.headers.get("set-cookie") ?? "").toMatch(/patchpr_session=;.*Max-Age=0/i);
    }
  });

  it("keeps database_busy retryable (503 + Retry-After) and hides upstream 5xx details", async () => {
    for (const route of ROUTES) {
      fetchMock.mockResolvedValueOnce(reply(503, { error: "database_busy" }));
      const busy = await route.call(
        await req(route.path, { method: route.method, body: "body" in route ? route.body : undefined, cookie: await cookie() }),
      );
      expect(busy.status, route.label).toBe(503);
      expect(busy.headers.get("retry-after")).toBe("5");
      fetchMock.mockResolvedValueOnce(reply(500, { detail: "Traceback: internals" }));
      const crash = await route.call(
        await req(route.path, { method: route.method, body: "body" in route ? route.body : undefined, cookie: await cookie() }),
      );
      expect(crash.status, route.label).toBe(502);
      expect(await crash.text()).not.toMatch(/Traceback|internals/);
    }
  });

  it("sends the session key only as a Bearer header and never returns it", async () => {
    for (const route of ROUTES) {
      fetchMock.mockReset();
      const upstreamBody =
        route.label === "GET list" ? [SOURCE] :
        route.label === "POST create" ? SOURCE :
        route.label === "POST poll" ? { status: "poll_requested", id: SOURCE_ID, poll_requested_at: "2026-12-14T11:00:00Z" } :
        route.label.startsWith("DELETE") ? { deleted: true, id: "x" } : TARGET;
      const status = route.label === "POST create" ? 201 : route.label === "POST poll" || route.label === "POST target" ? 202 : 200;
      fetchMock.mockResolvedValue(reply(status, upstreamBody));
      const response = await route.call(
        await req(route.path, { method: route.method, body: "body" in route ? route.body : undefined, cookie: await cookie() }),
      );
      expect(response.status, route.label).toBeLessThan(300);
      expect(response.headers.get("cache-control")).toBe("no-store");
      const text = await response.text();
      expect(text).not.toContain(TENANT_KEY);
      expect(text).not.toContain(TENANT_ID); // tenant ids are not echoed to the browser
      expect(upstreamCall().auth).toBe(`Bearer ${TENANT_KEY}`);
      expect(upstreamCall().url.startsWith(`${API}/tenants/${TENANT_ID}/api-sources`)).toBe(true);
    }
  });

  it("rejects unsafe path ids without calling the API", async () => {
    const bad = { params: Promise.resolve({ sourceId: "../../jobs", targetId: TARGET_ID }) };
    const responses = [
      await deleteSource(await req("/api/api-sources/x", { method: "DELETE", cookie: await cookie() }), bad),
      await pollSource(await req("/api/api-sources/x/poll", { method: "POST", cookie: await cookie() }), bad),
      await addTarget(await req("/api/api-sources/x/targets", { method: "POST", body: { target_repo: "a/b" }, cookie: await cookie() }), bad),
      await patchTarget(await req("/api/api-sources/x/targets/y", { method: "PATCH", body: { test_cmd: "x" }, cookie: await cookie() }), bad),
      await deleteTarget(await req("/api/api-sources/x/targets/y", { method: "DELETE", cookie: await cookie() }), bad),
    ];
    for (const response of responses) expect(response.status).toBe(400);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("GET /api/api-sources", () => {
  it("whitelists source and target fields and keeps targets embedded", async () => {
    fetchMock.mockResolvedValue(reply(200, [{ ...SOURCE, api_key: TENANT_KEY, extra: "x", targets: [{ ...TARGET, claim_token: "c" }] }]));
    const response = await listSources(await req("/api/api-sources", { cookie: await cookie() }));
    expect(response.status).toBe(200);
    const { sources } = await response.json();
    expect(sources).toHaveLength(1);
    expect(sources[0]).not.toHaveProperty("tenant_id");
    expect(sources[0]).not.toHaveProperty("api_key");
    expect(sources[0]).not.toHaveProperty("extra");
    expect(sources[0].last_spec_sha256).toBe("a".repeat(64));
    const { tenant_id: _tenantId, ...publicTarget } = TARGET;
    expect(sources[0].targets).toEqual([publicTarget]);
    expect(upstreamCall()).toMatchObject({ url: `${API}/tenants/${TENANT_ID}/api-sources`, method: "GET" });
  });

  it("maps an unexpected 2xx shape to 502", async () => {
    fetchMock.mockResolvedValue(reply(200, { sources: "nope" }));
    expect((await listSources(await req("/api/api-sources", { cookie: await cookie() }))).status).toBe(502);
  });
});

describe("POST /api/api-sources", () => {
  it("rejects an invalid source_type with 400 before calling the API", async () => {
    for (const sourceType of [undefined, "", "gitlab_repo", "HOSTED_URL", 7]) {
      const response = await createSource(
        await req("/api/api-sources", { method: "POST", body: { source_type: sourceType, spec_url: SOURCE.spec_url }, cookie: await cookie() }),
      );
      expect(response.status).toBe(400);
      expect((await response.json()).error).toMatch(/source_type/);
    }
    const invalidJson = await createSource(await req("/api/api-sources", { method: "POST", body: "{not json", cookie: await cookie() }));
    expect(invalidJson.status).toBe(400);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("forwards only the hosted_url fields and passes 201 through", async () => {
    fetchMock.mockResolvedValue(reply(201, SOURCE));
    const response = await createSource(
      await req("/api/api-sources", {
        method: "POST",
        cookie: await cookie(),
        body: {
          source_type: "hosted_url",
          name: "  Payments API ",
          spec_url: " https://specs.example.com/openapi.json ",
          poll_interval_minutes: 360,
          repo_full_name: "acme/ignored",
          verification_status: "verified",
          tenant_id: "someone-else",
        },
      }),
    );
    expect(response.status).toBe(201);
    expect((await response.json()).source.name).toBe("Payments API");
    expect(upstreamCall()).toMatchObject({ url: `${API}/tenants/${TENANT_ID}/api-sources`, method: "POST" });
    expect(upstreamCall().body).toEqual({
      source_type: "hosted_url",
      name: "Payments API",
      spec_url: "https://specs.example.com/openapi.json",
      poll_interval_minutes: 360,
    });
  });

  it("forwards github_repo fields with initial targets and passes 202 through", async () => {
    const github = { ...SOURCE, source_type: "github_repo", repo_full_name: "acme/api", spec_path: "openapi.json", verification_status: "pending", spec_url: null };
    fetchMock.mockResolvedValue(reply(202, github));
    const response = await createSource(
      await req("/api/api-sources", {
        method: "POST",
        cookie: await cookie(),
        body: {
          source_type: "github_repo",
          repo_full_name: "acme/api",
          base_branch: "develop",
          spec_url: "https://ignored.example.com",
          targets: [{ target_repo: "acme/client-web", test_cmd: " npm test ", verification_status: "verified" }],
        },
      }),
    );
    expect(response.status).toBe(202);
    expect(upstreamCall().body).toEqual({
      source_type: "github_repo",
      repo_full_name: "acme/api",
      spec_path: "openapi.json",
      base_branch: "develop",
      name: "api", // derived from the repository when omitted
      targets: [{ target_repo: "acme/client-web", test_cmd: "npm test" }],
    });
  });

  it("refuses non-https spec URLs and missing required fields locally", async () => {
    for (const body of [
      { source_type: "hosted_url", spec_url: "http://specs.example.com/openapi.json" },
      { source_type: "hosted_url", spec_url: "file:///etc/passwd" },
      { source_type: "hosted_url" },
      { source_type: "github_repo" },
      { source_type: "hosted_url", spec_url: SOURCE.spec_url, poll_interval_minutes: 2.5 },
      { source_type: "github_repo", repo_full_name: "acme/api", targets: "acme/client" },
    ]) {
      const response = await createSource(await req("/api/api-sources", { method: "POST", body, cookie: await cookie() }));
      expect(response.status, JSON.stringify(body)).toBe(400);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("passes 409 duplicates and formats FastAPI 422 validation errors", async () => {
    fetchMock.mockResolvedValueOnce(reply(409, { detail: "An API source with this repository/spec path or URL already exists" }));
    const dup = await createSource(await req("/api/api-sources", { method: "POST", body: { source_type: "hosted_url", spec_url: SOURCE.spec_url }, cookie: await cookie() }));
    expect(dup.status).toBe(409);
    expect((await dup.json()).error).toMatch(/already exists/);

    fetchMock.mockResolvedValueOnce(reply(422, { detail: "Invalid spec_url: Host resolves to an internal address" }));
    const ssrf = await createSource(await req("/api/api-sources", { method: "POST", body: { source_type: "hosted_url", spec_url: "https://10.0.0.1/x" }, cookie: await cookie() }));
    expect(ssrf.status).toBe(422);
    expect((await ssrf.json()).error).toMatch(/internal address/);

    fetchMock.mockResolvedValueOnce(
      reply(422, { detail: [{ loc: ["body", "repo_full_name"], msg: "Value error, Invalid repository slug", type: "value_error" }] }),
    );
    const invalid = await createSource(await req("/api/api-sources", { method: "POST", body: { source_type: "github_repo", repo_full_name: "bad slug" }, cookie: await cookie() }));
    expect(invalid.status).toBe(422);
    expect((await invalid.json()).error).toBe("repo_full_name: Invalid repository slug");

    fetchMock.mockResolvedValueOnce(reply(409, { detail: "tenant_github_installation_required" }));
    const noInstall = await createSource(await req("/api/api-sources", { method: "POST", body: { source_type: "github_repo", repo_full_name: "acme/api" }, cookie: await cookie() }));
    expect(noInstall.status).toBe(409);
    expect((await noInstall.json()).error).toBe("This workspace has no GitHub App installation yet.");
  });
});

describe("DELETE /api/api-sources/[sourceId] and POST .../poll", () => {
  it("deletes through the tenant path and passes 404 through", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { deleted: true, id: SOURCE_ID }));
    const ok = await deleteSource(await req(`/api/api-sources/${SOURCE_ID}`, { method: "DELETE", cookie: await cookie() }), sourceParams);
    expect(await ok.json()).toEqual({ deleted: true, id: SOURCE_ID });
    expect(upstreamCall()).toMatchObject({ url: `${API}/tenants/${TENANT_ID}/api-sources/${SOURCE_ID}`, method: "DELETE" });
    fetchMock.mockResolvedValueOnce(reply(404, { detail: `API source '${SOURCE_ID}' not found` }));
    const missing = await deleteSource(await req(`/api/api-sources/${SOURCE_ID}`, { method: "DELETE", cookie: await cookie() }), sourceParams);
    expect(missing.status).toBe(404);
  });

  it("requests a poll (202) and passes the 400 for GitHub sources through", async () => {
    fetchMock.mockResolvedValueOnce(reply(202, { status: "poll_requested", id: SOURCE_ID, poll_requested_at: "2026-12-14T11:00:00Z" }));
    const ok = await pollSource(await req(`/api/api-sources/${SOURCE_ID}/poll`, { method: "POST", cookie: await cookie() }), sourceParams);
    expect(ok.status).toBe(202);
    expect(await ok.json()).toEqual({ status: "poll_requested", id: SOURCE_ID, poll_requested_at: "2026-12-14T11:00:00Z" });
    expect(upstreamCall()).toMatchObject({ url: `${API}/tenants/${TENANT_ID}/api-sources/${SOURCE_ID}/poll`, method: "POST" });
    fetchMock.mockResolvedValueOnce(reply(400, { detail: "Only hosted_url sources can be polled" }));
    const github = await pollSource(await req(`/api/api-sources/${SOURCE_ID}/poll`, { method: "POST", cookie: await cookie() }), sourceParams);
    expect(github.status).toBe(400);
    expect((await github.json()).error).toBe("Only hosted_url sources can be polled");
  });
});

describe("targets", () => {
  it("adds a client repo with only target_repo / base_branch / test_cmd", async () => {
    fetchMock.mockResolvedValue(reply(202, { ...TARGET, verification_status: "pending" }));
    const response = await addTarget(
      await req(`/api/api-sources/${SOURCE_ID}/targets`, {
        method: "POST",
        cookie: await cookie(),
        body: { target_repo: " acme/client-web ", base_branch: "develop", test_cmd: "", verification_status: "verified", api_source_id: "other" },
      }),
      sourceParams,
    );
    expect(response.status).toBe(202);
    expect((await response.json()).target).not.toHaveProperty("tenant_id");
    expect(upstreamCall()).toMatchObject({ url: `${API}/tenants/${TENANT_ID}/api-sources/${SOURCE_ID}/targets`, method: "POST" });
    expect(upstreamCall().body).toEqual({ target_repo: "acme/client-web", base_branch: "develop" });
  });

  it("validates locally and passes 409 duplicates / 422 credential errors through", async () => {
    for (const body of [{}, { target_repo: "  " }, { target_repo: "a/b", test_cmd: 5 }, { target_repo: "a/b", test_cmd: "x".repeat(501) }]) {
      const response = await addTarget(await req(`/api/api-sources/${SOURCE_ID}/targets`, { method: "POST", body, cookie: await cookie() }), sourceParams);
      expect(response.status, JSON.stringify(body)).toBe(400);
    }
    expect(fetchMock).not.toHaveBeenCalled();
    fetchMock.mockResolvedValueOnce(reply(409, { detail: "This client repository is already subscribed to the API source" }));
    const dup = await addTarget(await req(`/api/api-sources/${SOURCE_ID}/targets`, { method: "POST", body: { target_repo: "a/b" }, cookie: await cookie() }), sourceParams);
    expect(dup.status).toBe(409);
    expect((await dup.json()).error).toMatch(/already subscribed/);
    const secretCmd = "pytest --token=ghp_FAKEFAKEFAKEFAKEFAKEFAKE";
    fetchMock.mockResolvedValueOnce(reply(422, { detail: "test_cmd must not contain credentials (tokens, passwords, keys...)" }));
    const leak = await addTarget(
      await req(`/api/api-sources/${SOURCE_ID}/targets`, { method: "POST", body: { target_repo: "a/b", test_cmd: secretCmd }, cookie: await cookie() }),
      sourceParams,
    );
    expect(leak.status).toBe(422);
    expect(await leak.text()).not.toContain("ghp_FAKE");
  });

  it("PATCH forwards only test_cmd / base_branch (blank test_cmd clears it)", async () => {
    fetchMock.mockResolvedValue(reply(200, { ...TARGET, test_cmd: null }));
    const response = await patchTarget(
      await req(`/api/api-sources/${SOURCE_ID}/targets/${TARGET_ID}`, {
        method: "PATCH",
        cookie: await cookie(),
        body: { test_cmd: "   ", base_branch: " release ", target_repo: "evil/repo", verification_status: "verified" },
      }),
      targetParams,
    );
    expect(response.status).toBe(200);
    expect((await response.json()).target.test_cmd).toBeNull();
    expect(upstreamCall()).toMatchObject({ url: `${API}/tenants/${TENANT_ID}/api-sources/${SOURCE_ID}/targets/${TARGET_ID}`, method: "PATCH" });
    expect(upstreamCall().body).toEqual({ test_cmd: null, base_branch: "release" });
  });

  it("PATCH refuses empty or invalid updates and passes 422 / 404 through", async () => {
    for (const body of [{}, { target_repo: "evil/repo" }, { test_cmd: 5 }, { base_branch: "  " }, { base_branch: null }]) {
      const response = await patchTarget(await req(`/api/api-sources/${SOURCE_ID}/targets/${TARGET_ID}`, { method: "PATCH", body, cookie: await cookie() }), targetParams);
      expect(response.status, JSON.stringify(body)).toBe(400);
    }
    expect(fetchMock).not.toHaveBeenCalled();
    fetchMock.mockResolvedValueOnce(reply(422, { detail: [{ loc: ["body", "test_cmd"], msg: "Value error, Command not allowed", type: "value_error" }] }));
    const invalid = await patchTarget(await req(`/api/api-sources/${SOURCE_ID}/targets/${TARGET_ID}`, { method: "PATCH", body: { test_cmd: "rm -rf /" }, cookie: await cookie() }), targetParams);
    expect(invalid.status).toBe(422);
    expect((await invalid.json()).error).toBe("test_cmd: Command not allowed");
    fetchMock.mockResolvedValueOnce(reply(404, { detail: `Target '${TARGET_ID}' not found` }));
    const missing = await patchTarget(await req(`/api/api-sources/${SOURCE_ID}/targets/${TARGET_ID}`, { method: "PATCH", body: { test_cmd: "pytest" }, cookie: await cookie() }), targetParams);
    expect(missing.status).toBe(404);
  });

  it("DELETE unsubscribes through the tenant path", async () => {
    fetchMock.mockResolvedValue(reply(200, { deleted: true, id: TARGET_ID }));
    const response = await deleteTarget(await req(`/api/api-sources/${SOURCE_ID}/targets/${TARGET_ID}`, { method: "DELETE", cookie: await cookie() }), targetParams);
    expect(await response.json()).toEqual({ deleted: true, id: TARGET_ID });
    expect(upstreamCall()).toMatchObject({ url: `${API}/tenants/${TENANT_ID}/api-sources/${SOURCE_ID}/targets/${TARGET_ID}`, method: "DELETE" });
  });

  it("uses the GitHub sign-in session token for linked OAuth sessions", async () => {
    fetchMock.mockResolvedValue(reply(200, []));
    const response = await listSources(await req("/api/api-sources", { cookie: await cookie("oauth") }));
    expect(response.status).toBe(200);
    expect(upstreamCall().auth).toBe(`Bearer ${SESSION_TOKEN}`);
    expect(await response.text()).not.toContain(SESSION_TOKEN);
  });
});

describe("body builders", () => {
  it("derives a hosted source name from the URL host and keeps explicit names", () => {
    expect(buildCreateSourceBody({ source_type: "hosted_url", spec_url: "https://specs.example.com/a.json" })).toEqual({
      ok: true,
      body: { source_type: "hosted_url", spec_url: "https://specs.example.com/a.json", name: "specs.example.com" },
    });
    expect(buildCreateSourceBody(null)).toEqual({ ok: false, error: "Invalid request body." });
    expect(buildTargetPatchBody({ test_cmd: null })).toEqual({ ok: true, body: { test_cmd: null } });
  });

  it("drops malformed sources and targets from list payloads", () => {
    expect(sanitizeSourceList({})).toBeNull();
    const list = sanitizeSourceList([null, { id: 3 }, { ...SOURCE, targets: [null, { id: 1 }, TARGET] }]);
    expect(list).toHaveLength(1);
    expect((list?.[0].targets as unknown[]).length).toBe(1);
  });
});

describe("API sources polling", () => {
  const source = (status: string, targets: string[] = [], lastPolledAt: string | null = null) => ({
    id: `s-${status}-${targets.join("-")}`,
    verification_status: status,
    last_polled_at: lastPolledAt,
    targets: targets.map((verification_status) => ({ verification_status })),
  });

  it("polls every 10s while any source or subscribed client repo is pending", () => {
    expect(API_SOURCE_POLL_MS).toBe(10_000);
    expect(apiSourcesPollDelay({ sources: [source("pending")] })).toBe(API_SOURCE_POLL_MS);
    expect(apiSourcesPollDelay({ sources: [source("verified", ["verified", "pending"])] })).toBe(API_SOURCE_POLL_MS);
  });

  it("stops completely when nothing is pending and no poll is awaited", () => {
    expect(apiSourcesPollDelay({ sources: [source("verified", ["verified", "rejected"]), source("rejected")] })).toBeNull();
    expect(apiSourcesPollDelay({ sources: [] })).toBeNull();
    expect(apiSourcesPollDelay(null)).toBeNull();
  });

  it("after Poll now, polls until last_polled_at advances or the watch times out", () => {
    const now = 1_000_000;
    const before = { sources: [{ ...source("verified", ["verified"], "2026-12-14T10:00:00Z"), id: "hosted" }] };
    const watch = { sourceId: "hosted", lastPolledAt: "2026-12-14T10:00:00Z", until: now + POLL_NOW_WATCH_MS };
    expect(apiSourcesPollDelay(before, watch, now)).toBe(API_SOURCE_POLL_MS);
    expect(isWatchActive(before, watch, now)).toBe(true);
    const after = { sources: [{ ...before.sources[0], last_polled_at: "2026-12-14T10:01:00Z" }] };
    expect(apiSourcesPollDelay(after, watch, now)).toBeNull(); // the worker polled: stop
    expect(apiSourcesPollDelay(before, watch, now + POLL_NOW_WATCH_MS)).toBeNull(); // gave up waiting
    expect(apiSourcesPollDelay({ sources: [] }, watch, now)).toBeNull(); // source deleted meanwhile
  });
});
