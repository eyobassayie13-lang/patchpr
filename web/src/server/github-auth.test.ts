// GitHub sign-in through the BFF: OAuth start/callback (state cookie), the auth config endpoint,
// installation linking, repository pickers, onboarding sessions and logout. Upstream is mocked;
// every token below is fake.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { GET as authConfig } from "@/app/api/auth/config/route";
import { GET as callback } from "@/app/api/auth/github/callback/route";
import { GET as start } from "@/app/api/auth/github/start/route";
import { POST as logout } from "@/app/api/auth/logout/route";
import { GET as installations } from "@/app/api/github/installations/route";
import { POST as linkInstallation } from "@/app/api/github/link-installation/route";
import { GET as repositories } from "@/app/api/github/repositories/route";
import { GET as listKeys } from "@/app/api/keys/route";
import { GET as me } from "@/app/api/me/route";

import { loginLimiter } from "./rate-limit";
import { OAUTH_STATE_COOKIE, SESSION_COOKIE, openSession, sealSession, type Session } from "./session";

const SECRET = "github-test-secret-0123456789abcdef-0123456789ab"; // fake
const ORIGIN = "http://localhost:3000";
const SESSION_TOKEN = "ppr_ses_" + "5".repeat(64); // fake
const TENANT_KEY = "ppr_tnt_" + "T".repeat(32); // fake
const STATE = "a1".repeat(32);
const TENANT = {
  id: "6b1d9c1e-0000-4000-8000-0000000000aa",
  name: "acme-org",
  slug: null,
  github_installation_id: "502",
  daily_job_limit: 5,
  max_tokens_per_job: 20000,
  created_at: "2026-12-15T00:00:00Z",
};
const OAUTH: Session = { authType: "oauth", token: SESSION_TOKEN, tenantId: TENANT.id, githubLogin: "alice" };
const ONBOARDING: Session = { authType: "oauth", token: SESSION_TOKEN, tenantId: null, githubLogin: "alice" };
const INVITE: Session = { authType: "tenant_key", token: TENANT_KEY, tenantId: TENANT.id };

let fetchMock: ReturnType<typeof vi.fn>;

function reply(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

async function cookieFor(session: Session) {
  return `${SESSION_COOKIE}=${await sealSession(session, SECRET)}`;
}

function req(path: string, init: { method?: string; body?: unknown; cookie?: string; origin?: string | null; ip?: string } = {}) {
  const headers: Record<string, string> = { "x-forwarded-for": init.ip ?? "198.51.100.1" };
  if (init.cookie) headers.cookie = init.cookie;
  if (init.origin !== null && init.method && init.method !== "GET") headers.origin = init.origin ?? ORIGIN;
  if (init.body !== undefined) headers["content-type"] = "application/json";
  return new NextRequest(`${ORIGIN}${path}`, {
    method: init.method ?? "GET",
    headers,
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
  });
}

function sessionFromSetCookie(response: Response): string | undefined {
  return /patchpr_session=([^;]+)/.exec(response.headers.get("set-cookie") ?? "")?.[1];
}

function expectNoSecretsLogged(...secrets: string[]) {
  for (const call of (console.error as unknown as ReturnType<typeof vi.fn>).mock.calls) {
    for (const secret of secrets) expect(JSON.stringify(call)).not.toContain(secret);
  }
}

beforeEach(() => {
  vi.stubEnv("SESSION_SECRET", SECRET);
  vi.stubEnv("PATCHPR_API_URL", "https://api.example.test");
  vi.stubEnv("GITHUB_OAUTH_CLIENT_ID", "Iv1.fakeclientid0001");
  vi.stubEnv("GITHUB_APP_SLUG", "patchpr-test-app");
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("GET /api/auth/config", () => {
  it("reports whether GitHub sign-in is on, with the install URL and nothing secret", async () => {
    const response = await authConfig(req("/api/auth/config"));
    expect(await response.json()).toEqual({
      githubOAuthEnabled: true,
      installUrl: "https://github.com/apps/patchpr-test-app/installations/new",
    });
    vi.stubEnv("GITHUB_OAUTH_CLIENT_ID", "");
    vi.stubEnv("GITHUB_APP_SLUG", "bad slug/..");
    expect(await (await authConfig(req("/api/auth/config"))).json()).toEqual({ githubOAuthEnabled: false, installUrl: null });
  });
});

describe("GET /api/auth/github/start", () => {
  it("sets a short-lived HttpOnly state cookie and redirects to GitHub with the same state", async () => {
    const response = await start(req("/api/auth/github/start", { ip: "10.1.0.1" }));
    expect(response.status).toBe(303);
    const location = new URL(response.headers.get("location") ?? "");
    expect(`${location.origin}${location.pathname}`).toBe("https://github.com/login/oauth/authorize");
    expect(location.searchParams.get("client_id")).toBe("Iv1.fakeclientid0001");
    expect(location.searchParams.get("redirect_uri")).toBe(`${ORIGIN}/api/auth/github/callback`);
    const state = location.searchParams.get("state");
    expect(state).toMatch(/^[0-9a-f]{64}$/);
    const setCookie = response.headers.get("set-cookie") ?? "";
    expect(setCookie).toContain(`${OAUTH_STATE_COOKIE}=${state}`);
    expect(setCookie).toMatch(/HttpOnly/i);
    expect(setCookie).toMatch(/SameSite=lax/i);
    expect(setCookie).toMatch(/Path=\//);
    expect(setCookie).toMatch(/Max-Age=600/);
    expect(fetchMock).not.toHaveBeenCalled();
    // A second start gets a different state.
    const again = await start(req("/api/auth/github/start", { ip: "10.1.0.1" }));
    expect(new URL(again.headers.get("location") ?? "").searchParams.get("state")).not.toBe(state);
  });

  it("falls back to the sign-in page when GitHub sign-in is off or rate limited", async () => {
    vi.stubEnv("GITHUB_OAUTH_CLIENT_ID", "");
    const off = await start(req("/api/auth/github/start", { ip: "10.1.0.2" }));
    expect(off.headers.get("location")).toBe(`${ORIGIN}/?auth_error=github_disabled`);
    vi.stubEnv("GITHUB_OAUTH_CLIENT_ID", "Iv1.fakeclientid0001");
    vi.spyOn(loginLimiter, "check").mockReturnValue({ allowed: false, retryAfterSeconds: 60 });
    const limited = await start(req("/api/auth/github/start", { ip: "10.1.0.3" }));
    expect(limited.headers.get("location")).toBe(`${ORIGIN}/?auth_error=rate_limited`);
    expect(limited.headers.get("set-cookie") ?? "").not.toContain(OAUTH_STATE_COOKIE);
  });
});

describe("GET /api/auth/github/callback", () => {
  const stateCookie = `${OAUTH_STATE_COOKIE}=${STATE}`;

  it("rejects a state mismatch or missing state cookie without calling the API", async () => {
    for (const [query, cookie] of [
      [`code=abc&state=${"b2".repeat(32)}`, stateCookie],
      [`code=abc&state=${STATE}`, undefined],
      [`code=abc`, stateCookie],
      [`code=abc&state=${STATE.toUpperCase()}`, stateCookie],
    ] as const) {
      const response = await callback(req(`/api/auth/github/callback?${query}`, { cookie }));
      expect(response.status).toBe(303);
      expect(response.headers.get("location")).toBe(`${ORIGIN}/?auth_error=state_mismatch`);
      const setCookie = response.headers.get("set-cookie") ?? "";
      expect(setCookie).toMatch(new RegExp(`${OAUTH_STATE_COOKIE}=;.*Max-Age=0`, "i")); // always cleared
      expect(setCookie).not.toContain(`${SESSION_COOKIE}=`);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("handles a GitHub error redirect", async () => {
    const response = await callback(req(`/api/auth/github/callback?error=access_denied&state=${STATE}`, { cookie: stateCookie }));
    expect(response.headers.get("location")).toBe(`${ORIGIN}/?auth_error=access_denied`);
    const other = await callback(req(`/api/auth/github/callback?error=%3Cscript%3E&state=${STATE}`, { cookie: stateCookie }));
    expect(other.headers.get("location")).toBe(`${ORIGIN}/?auth_error=github_error`);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("exchanges the code server-side and seals only the ppr_ses_ token in the session cookie", async () => {
    fetchMock.mockResolvedValue(
      reply(200, {
        session_token: SESSION_TOKEN,
        expires_at: "2026-12-16T00:00:00Z",
        github_user: { id: "1001", login: "alice", avatar_url: null },
        tenant: TENANT,
        installations: [{ id: "502", account_login: "acme-org", account_type: "Organization" }],
        install_url: "https://github.com/apps/patchpr-test-app/installations/new",
      }),
    );
    const response = await callback(
      req(`/api/auth/github/callback?code=gh-code-123&state=${STATE}&installation_id=502`, { cookie: stateCookie }),
    );
    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe(`${ORIGIN}/`);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("https://api.example.test/auth/github/exchange");
    expect(init.method).toBe("POST");
    expect(init.headers.Authorization).toBeUndefined(); // public endpoint: no key is sent
    expect(JSON.parse(init.body)).toEqual({
      code: "gh-code-123",
      redirect_uri: `${ORIGIN}/api/auth/github/callback`,
      installation_id: "502",
    });
    const setCookie = response.headers.get("set-cookie") ?? "";
    expect(setCookie).not.toContain(SESSION_TOKEN);
    expect(setCookie).toMatch(/HttpOnly/i);
    expect(setCookie).toMatch(new RegExp(`${OAUTH_STATE_COOKIE}=;`));
    expect(await openSession(sessionFromSetCookie(response), SECRET)).toEqual(OAUTH);
    expectNoSecretsLogged(SESSION_TOKEN, "gh-code-123");
  });

  it("creates an onboarding session when no installation is linked yet", async () => {
    fetchMock.mockResolvedValue(
      reply(200, { session_token: SESSION_TOKEN, github_user: { id: "1", login: "alice" }, tenant: null, installations: [] }),
    );
    const response = await callback(req(`/api/auth/github/callback?code=c1&state=${STATE}`, { cookie: stateCookie }));
    expect(await openSession(sessionFromSetCookie(response), SECRET)).toEqual(ONBOARDING);
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ code: "c1", redirect_uri: `${ORIGIN}/api/auth/github/callback` });
  });

  it("maps API refusals to fixed reasons and never stores malformed tokens", async () => {
    const cases: Array<[number, unknown, string]> = [
      [409, { detail: "installation_already_linked" }, "installation_already_linked"],
      [403, { detail: "installation_not_accessible" }, "installation_not_accessible"],
      [400, { detail: "github_code_invalid" }, "github_code_invalid"],
      [400, { detail: "<b>surprise</b>" }, "sign_in_failed"],
      [429, { detail: "Rate limit exceeded" }, "rate_limited"],
      [500, { detail: "boom" }, "sign_in_failed"],
      [200, { session_token: "ppr_tnt_" + "x".repeat(32), github_user: { login: "alice" }, tenant: null }, "sign_in_failed"],
      [200, { session_token: SESSION_TOKEN, github_user: { login: "../evil" }, tenant: null }, "sign_in_failed"],
      [200, { session_token: SESSION_TOKEN, github_user: { login: "alice" }, tenant: { id: "../x" } }, "sign_in_failed"],
    ];
    for (const [status, body, reason] of cases) {
      fetchMock.mockResolvedValueOnce(reply(status, body));
      const response = await callback(req(`/api/auth/github/callback?code=c2&state=${STATE}`, { cookie: stateCookie }));
      expect(response.headers.get("location"), JSON.stringify(body)).toBe(`${ORIGIN}/?auth_error=${reason}`);
      expect(response.headers.get("set-cookie") ?? "").not.toContain(`${SESSION_COOKIE}=`);
    }
    fetchMock.mockRejectedValueOnce(new TypeError("fetch failed"));
    const down = await callback(req(`/api/auth/github/callback?code=c3&state=${STATE}`, { cookie: stateCookie }));
    expect(down.headers.get("location")).toBe(`${ORIGIN}/?auth_error=unavailable`);
  });
});

describe("POST /api/github/link-installation", () => {
  it("refuses cross-site or Origin-less requests before calling the API", async () => {
    const cookie = await cookieFor(ONBOARDING);
    for (const origin of ["https://evil.example", "null", null]) {
      const response = await linkInstallation(
        req("/api/github/link-installation", { method: "POST", body: { installation_id: "502" }, cookie, origin }),
      );
      expect(response.status).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("links the installation and re-seals the cookie with the tenant", async () => {
    fetchMock.mockResolvedValue(reply(200, { tenant: { ...TENANT, api_key: "never" } }));
    const response = await linkInstallation(
      req("/api/github/link-installation", { method: "POST", body: { installation_id: "502" }, cookie: await cookieFor(ONBOARDING) }),
    );
    expect(response.status).toBe(200);
    const text = await response.text();
    expect(JSON.parse(text)).toEqual({ tenant: TENANT });
    expect(text).not.toContain("api_key");
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("https://api.example.test/auth/github/link-installation");
    expect(init.headers.Authorization).toBe(`Bearer ${SESSION_TOKEN}`);
    expect(JSON.parse(init.body)).toEqual({ installation_id: "502" });
    expect(await openSession(sessionFromSetCookie(response), SECRET)).toEqual(OAUTH);
  });

  it("validates input, requires a GitHub sign-in and passes ownership refusals through", async () => {
    const cookie = await cookieFor(ONBOARDING);
    const bad = await linkInstallation(req("/api/github/link-installation", { method: "POST", body: { installation_id: "5 OR 1" }, cookie }));
    expect(bad.status).toBe(400);
    const invite = await linkInstallation(
      req("/api/github/link-installation", { method: "POST", body: { installation_id: "502" }, cookie: await cookieFor(INVITE) }),
    );
    expect(invite.status).toBe(409);
    expect(fetchMock).not.toHaveBeenCalled();

    fetchMock.mockResolvedValue(reply(409, { detail: "installation_already_linked" }));
    const taken = await linkInstallation(req("/api/github/link-installation", { method: "POST", body: { installation_id: "502" }, cookie }));
    expect(taken.status).toBe(409);
    expect(await taken.json()).toEqual({
      error: "This installation is already connected to another PatchPR workspace.",
      code: "installation_already_linked",
    });
    expect(taken.headers.get("set-cookie")).toBeNull();
  });
});

describe("GET /api/github/installations and /api/github/repositories", () => {
  it("lists installations for an onboarding session, filtering malformed entries", async () => {
    fetchMock.mockResolvedValue(
      reply(200, {
        installations: [
          { id: "501", account_login: "alice", account_type: "User" },
          { id: "x", account_login: "bad", account_type: "User" },
          { id: "502", account_login: "<script>", account_type: "Organization" },
        ],
        install_url: "https://github.com/apps/patchpr-test-app/installations/new",
      }),
    );
    const response = await installations(req("/api/github/installations", { cookie: await cookieFor(ONBOARDING) }));
    expect(await response.json()).toEqual({
      installations: [{ id: "501", account_login: "alice", account_type: "User" }],
      installUrl: "https://github.com/apps/patchpr-test-app/installations/new",
    });
    expect(fetchMock.mock.calls[0][1].headers.Authorization).toBe(`Bearer ${SESSION_TOKEN}`);
  });

  it("returns repositories for the repo pickers", async () => {
    fetchMock.mockResolvedValue(
      reply(200, {
        repositories: [
          { full_name: "acme-org/api", default_branch: "main", private: true },
          { full_name: "acme-org/client", default_branch: "develop", private: false },
          { full_name: "not a repo", default_branch: "main", private: false },
        ],
      }),
    );
    const response = await repositories(req("/api/github/repositories", { cookie: await cookieFor(OAUTH) }));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      repositories: [
        { full_name: "acme-org/api", default_branch: "main", private: true },
        { full_name: "acme-org/client", default_branch: "develop", private: false },
      ],
    });
    expect(fetchMock.mock.calls[0][0]).toBe("https://api.example.test/auth/github/repositories");
  });

  it("keeps the dashboard session when only the GitHub token expired", async () => {
    fetchMock.mockResolvedValue(reply(401, { detail: "github_token_expired" }));
    const response = await repositories(req("/api/github/repositories", { cookie: await cookieFor(OAUTH) }));
    expect(response.status).toBe(409);
    expect((await response.json()).code).toBe("github_token_expired");
    expect(response.headers.get("set-cookie")).toBeNull(); // not signed out
    // A real session failure still signs out.
    fetchMock.mockResolvedValue(reply(401, { detail: "Invalid Bearer token" }));
    const revoked = await repositories(req("/api/github/repositories", { cookie: await cookieFor(OAUTH) }));
    expect(revoked.status).toBe(401);
    expect(revoked.headers.get("set-cookie")).toMatch(/patchpr_session=;/);
  });

  it("falls back for invite-key and onboarding sessions without calling the API", async () => {
    const invite = await repositories(req("/api/github/repositories", { cookie: await cookieFor(INVITE) }));
    expect(invite.status).toBe(409);
    expect((await invite.json()).code).toBe("github_session_required");
    const onboarding = await repositories(req("/api/github/repositories", { cookie: await cookieFor(ONBOARDING) }));
    expect(onboarding.status).toBe(409);
    expect((await onboarding.json()).code).toBe("installation_required");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("onboarding sessions on workspace routes", () => {
  it("/api/me reports the GitHub sign-in without a tenant; workspace routes answer 409", async () => {
    const cookie = await cookieFor(ONBOARDING);
    expect(await (await me(req("/api/me", { cookie }))).json()).toEqual({
      tenant: null,
      auth: { type: "oauth", githubLogin: "alice" },
    });
    const keys = await listKeys(req("/api/keys", { cookie }));
    expect(keys.status).toBe(409);
    expect((await keys.json()).code).toBe("installation_required");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("/api/me for a linked GitHub sign-in uses the session token upstream", async () => {
    fetchMock.mockResolvedValue(reply(200, TENANT));
    const response = await me(req("/api/me", { cookie: await cookieFor(OAUTH) }));
    expect(await response.json()).toEqual({ tenant: TENANT, auth: { type: "oauth", githubLogin: "alice" } });
    expect(fetchMock.mock.calls[0][1].headers.Authorization).toBe(`Bearer ${SESSION_TOKEN}`);
  });
});

describe("POST /api/auth/logout", () => {
  it("revokes a GitHub session upstream, then clears the cookie", async () => {
    fetchMock.mockResolvedValue(reply(200, { logged_out: true }));
    const response = await logout(req("/api/auth/logout", { method: "POST", cookie: await cookieFor(OAUTH) }));
    expect(response.status).toBe(200);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("https://api.example.test/auth/logout");
    expect(init.method).toBe("POST");
    expect(init.headers.Authorization).toBe(`Bearer ${SESSION_TOKEN}`);
    expect(response.headers.get("set-cookie")).toMatch(/patchpr_session=;.*Max-Age=0/i);
  });

  it("still clears the cookie when the API is unreachable, and never calls it for invite keys", async () => {
    fetchMock.mockRejectedValue(new TypeError("fetch failed"));
    const down = await logout(req("/api/auth/logout", { method: "POST", cookie: await cookieFor(OAUTH) }));
    expect(down.headers.get("set-cookie")).toMatch(/patchpr_session=;/);
    expectNoSecretsLogged(SESSION_TOKEN);
    fetchMock.mockClear();
    const invite = await logout(req("/api/auth/logout", { method: "POST", cookie: await cookieFor(INVITE) }));
    expect(invite.headers.get("set-cookie")).toMatch(/patchpr_session=;/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("refuses a cross-site logout", async () => {
    const response = await logout(req("/api/auth/logout", { method: "POST", cookie: await cookieFor(OAUTH), origin: "https://evil.example" }));
    expect(response.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("secrets that must never exist in web/", () => {
  it("contains neither the GitHub OAuth client secret variable nor the admin API key variable", () => {
    const forbidden = ["GITHUB_OAUTH_CLIENT_" + "SECRET", "PATCHPR_" + "API_KEY"];
    const root = fileURLToPath(new URL("../..", import.meta.url));
    const skip = new Set(["node_modules", ".next", ".netlify", ".git"]);
    const hits: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        if (skip.has(name)) continue;
        const path = join(dir, name);
        if (statSync(path).isDirectory()) walk(path);
        else if (forbidden.some((needle) => readFileSync(path, "latin1").includes(needle))) hits.push(relative(root, path));
      }
    };
    walk(root);
    expect(hits).toEqual([]);
  });
});
