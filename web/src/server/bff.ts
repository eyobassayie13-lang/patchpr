// Backend-for-frontend helpers for route handlers. Server-only: imported by src/app/api/** only.
//
// The browser talks to /api/* on this app; only this module talks to the PatchPR API, with the
// tenant key or GitHub sign-in session token taken from the encrypted session cookie. No admin
// key and no GitHub OAuth client secret exist in this app.

import { unstable_rethrow } from "next/navigation";
import { NextResponse, type NextRequest } from "next/server";

import { describeApiError } from "./sanitize";
import { SESSION_COOKIE, openSession, sessionCookieOptions, type Session, type TenantSession } from "./session";

const UPSTREAM_TIMEOUT_MS = 60_000; // Render Free can take tens of seconds to wake up

export class ConfigError extends Error {}

/** The API answered 2xx with a body this app cannot use (not JSON, or the wrong shape). */
export class UpstreamFormatError extends Error {
  constructor() {
    super("unexpected upstream response");
    this.name = "UpstreamFormatError";
  }
}

export function sessionSecret(): string {
  const secret = process.env.SESSION_SECRET ?? "";
  if (new TextEncoder().encode(secret).length < 32) {
    throw new ConfigError("SESSION_SECRET is missing or shorter than 32 bytes");
  }
  return secret;
}

export function apiBaseUrl(): string {
  const raw = (process.env.PATCHPR_API_URL ?? "").trim().replace(/\/+$/, "");
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ConfigError("PATCHPR_API_URL is missing or not a URL");
  }
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  if (url.protocol !== "https:" && !(local && url.protocol === "http:")) {
    throw new ConfigError("PATCHPR_API_URL must use https (http only for localhost)");
  }
  return raw;
}

export interface UpstreamResult {
  status: number;
  data: unknown; // null when the body was empty or not JSON
}

/** Calls the PatchPR API. `path` must already be URL-encoded where it contains user input. */
export async function upstream(
  path: string,
  apiKey: string | null, // null only for public endpoints (the GitHub code exchange)
  init: { method?: string; body?: unknown; timeoutMs?: number } = {},
): Promise<UpstreamResult> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (apiKey !== null) headers.Authorization = `Bearer ${apiKey}`;
  if (init.body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(`${apiBaseUrl()}${path}`, {
    method: init.method ?? "GET",
    headers,
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(init.timeoutMs ?? UPSTREAM_TIMEOUT_MS),
  });
  let data: unknown = null;
  const text = await response.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  return { status: response.status, data };
}

/** Machine-readable reasons the browser acts on (it never sees raw upstream details). */
export const ERROR_CODES = new Set([
  "installation_required",
  "installation_not_accessible",
  "installation_already_linked",
  "github_token_expired",
]);

export function jsonError(status: number, message: string, code?: string): NextResponse {
  return NextResponse.json(code ? { error: message, code } : { error: message }, { status });
}

function upstreamCode(data: unknown): string | undefined {
  const detail = typeof data === "object" && data !== null ? (data as { detail?: unknown }).detail : undefined;
  return typeof detail === "string" && ERROR_CODES.has(detail) ? detail : undefined;
}

// --- GitHub sign-in configuration (server-side env; the client secret lives only on the API) ---

const GITHUB_CLIENT_ID_PATTERN = /^[A-Za-z0-9._-]{1,100}$/;
const GITHUB_APP_SLUG_PATTERN = /^[A-Za-z0-9][A-Za-z0-9-]{0,99}$/;

/** GITHUB_OAUTH_CLIENT_ID, or null when GitHub sign-in is off (invite-key sign-in only). */
export function githubOAuthClientId(): string | null {
  const value = (process.env.GITHUB_OAUTH_CLIENT_ID ?? "").trim();
  return GITHUB_CLIENT_ID_PATTERN.test(value) ? value : null;
}

/** https://github.com/apps/<GITHUB_APP_SLUG>/installations/new, or null when unset. */
export function githubInstallUrl(): string | null {
  const slug = (process.env.GITHUB_APP_SLUG ?? "").trim();
  return GITHUB_APP_SLUG_PATTERN.test(slug) ? `https://github.com/apps/${slug}/installations/new` : null;
}

export function clearSession(response: NextResponse): NextResponse {
  response.cookies.set(SESSION_COOKIE, "", sessionCookieOptions(0));
  return response;
}

/** 401 that also logs the browser out (missing/expired session or key rejected upstream). */
export function unauthorized(message = "Please sign in."): NextResponse {
  return clearSession(jsonError(401, message));
}

/**
 * CSRF check for state-changing requests (anything but GET/HEAD/OPTIONS), independent of the
 * SameSite=Lax cookie: the Origin header must name this app's own host. Browsers send Origin on
 * every fetch() POST/PUT/DELETE; when it is absent, only an explicit `Sec-Fetch-Site:
 * same-origin` is accepted. Anything else (other site, "null", missing) is refused.
 */
export function isCrossSiteMutation(request: NextRequest): boolean {
  if (["GET", "HEAD", "OPTIONS"].includes(request.method)) return false;
  const origin = request.headers.get("origin");
  if (!origin) return request.headers.get("sec-fetch-site") !== "same-origin";
  try {
    const url = new URL(origin);
    return url.host !== request.nextUrl.host || !["http:", "https:"].includes(url.protocol);
  } catch {
    return true; // "null" or garbage
  }
}

/** Maps an upstream error to a browser response; an upstream 401 ends the session. */
export function upstreamError(result: UpstreamResult): NextResponse {
  const code = upstreamCode(result.data);
  if (result.status === 401 && code === "github_token_expired") {
    // Only GitHub's own token lapsed (repo pickers): the PatchPR session itself is still valid.
    return jsonError(409, describeApiError(409, result.data), code);
  }
  if (result.status === 401) return unauthorized(describeApiError(401, result.data));
  // 503 (database busy) stays retryable; other upstream 5xx become 502 Bad Gateway.
  const status = result.status === 503 ? 503 : result.status >= 500 ? 502 : result.status;
  const response = jsonError(status, describeApiError(result.status, result.data), code);
  if (result.status === 503) response.headers.set("Retry-After", "5");
  return response;
}

export async function readJsonBody(request: NextRequest): Promise<Record<string, unknown> | null> {
  try {
    const body = await request.json();
    return typeof body === "object" && body !== null && !Array.isArray(body) ? body : null;
  } catch {
    return null;
  }
}

/**
 * Runs a handler with the caller's tenant-scoped session. Handles: no/invalid session (401 +
 * clear cookie), GitHub sign-ins not linked to an installation yet (409 installation_required),
 * cross-site mutations (403), configuration errors and network failures (502/500), without ever
 * logging the session or its token.
 */
export async function withSession(
  request: NextRequest,
  handler: (session: TenantSession) => Promise<NextResponse>,
): Promise<NextResponse> {
  return withAnySession(request, async (session) => {
    if (session.tenantId === null) {
      return jsonError(409, "Connect a GitHub App installation to use this workspace.", "installation_required");
    }
    return handler({ tenantId: session.tenantId, apiKey: session.token, authType: session.authType });
  });
}

/** Like withSession, but also for GitHub sign-ins without a linked installation. */
export async function withAnySession(
  request: NextRequest,
  handler: (session: Session) => Promise<NextResponse>,
): Promise<NextResponse> {
  if (isCrossSiteMutation(request)) return jsonError(403, "Cross-site request refused.");
  // Read outside the try: during prerendering this read is how Next.js marks the route dynamic.
  const token = request.cookies.get(SESSION_COOKIE)?.value;
  try {
    const session = await openSession(token, sessionSecret());
    if (!session) return unauthorized();
    return await handler(session);
  } catch (error) {
    return handleFailure(error);
  }
}

export function handleFailure(error: unknown): NextResponse {
  unstable_rethrow(error); // Next.js control flow (prerender interruption etc.) is not a failure
  if (error instanceof UpstreamFormatError) {
    console.error("patchpr-web upstream returned an unexpected response");
    return jsonError(502, "Unexpected response from the PatchPR API. Please try again.");
  }
  if (error instanceof ConfigError) {
    console.error(`patchpr-web configuration error: ${error.message}`);
    return jsonError(500, "The dashboard is not configured correctly.");
  }
  // Only the error class is logged: messages could echo URLs or headers.
  const name = error instanceof Error ? error.name : "Error";
  console.error(`patchpr-web upstream request failed (${name})`);
  if (name === "TimeoutError") return jsonError(504, "PatchPR API did not respond in time. Please try again.");
  return jsonError(502, "Could not reach the PatchPR API. Please try again.");
}

