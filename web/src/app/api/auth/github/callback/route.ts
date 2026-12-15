import { NextResponse, type NextRequest } from "next/server";

import { ConfigError, sessionSecret, upstream } from "@/server/bff";
import {
  GITHUB_LOGIN_PATTERN,
  OAUTH_STATE_COOKIE,
  SESSION_COOKIE,
  SESSION_TOKEN_PATTERN,
  oauthStateCookieOptions,
  oauthStatesMatch,
  sealSession,
  sessionCookieOptions,
} from "@/server/session";
import { toTenantProfile } from "@/server/tenant";

const CODE_PATTERN = /^[A-Za-z0-9_-]{1,256}$/;
const INSTALLATION_ID_PATTERN = /^[0-9]{1,20}$/;
// API error details that are safe and useful to show after a failed sign-in.
const PASSTHROUGH_REASONS = new Set([
  "installation_not_accessible",
  "installation_already_linked",
  "github_code_invalid",
  "invalid_redirect_uri",
  "github_oauth_not_configured",
]);

/** Back to the dashboard with a fixed reason code. The state cookie is always cleared. */
function finish(request: NextRequest, reason?: string): NextResponse {
  const target = new URL(reason ? `/?auth_error=${reason}` : "/", request.nextUrl.origin);
  const response = NextResponse.redirect(target, 303);
  response.cookies.set(OAUTH_STATE_COOKIE, "", oauthStateCookieOptions(0));
  response.headers.set("Cache-Control", "no-store");
  return response;
}

/**
 * GitHub redirects here with ?code&state. The state must equal the HttpOnly cookie set by
 * /api/auth/github/start (constant-time compare); the code is exchanged by the PatchPR API,
 * which holds the client secret. Only the opaque ppr_ses_ session token is kept, sealed in the
 * session cookie. Neither the code nor any token is logged or put in a URL.
 */
export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  const stateCookie = request.cookies.get(OAUTH_STATE_COOKIE)?.value;
  if (params.get("error")) return finish(request, params.get("error") === "access_denied" ? "access_denied" : "github_error");
  if (!oauthStatesMatch(params.get("state"), stateCookie)) return finish(request, "state_mismatch");
  const code = params.get("code") ?? "";
  if (!CODE_PATTERN.test(code)) return finish(request, "missing_code");
  const installationId = params.get("installation_id");

  try {
    const secret = sessionSecret();
    const body: Record<string, string> = { code, redirect_uri: `${request.nextUrl.origin}/api/auth/github/callback` };
    if (installationId && INSTALLATION_ID_PATTERN.test(installationId)) body.installation_id = installationId;
    const result = await upstream("/auth/github/exchange", null, { method: "POST", body });
    if (result.status !== 200) {
      const detail = typeof result.data === "object" && result.data !== null ? (result.data as { detail?: unknown }).detail : null;
      if (typeof detail === "string" && PASSTHROUGH_REASONS.has(detail)) return finish(request, detail);
      if (result.status === 429) return finish(request, "rate_limited");
      return finish(request, "sign_in_failed");
    }
    const data = (typeof result.data === "object" && result.data !== null ? result.data : {}) as Record<string, unknown>;
    const token = data.session_token;
    const login = (data.github_user as { login?: unknown } | undefined)?.login;
    const tenant = data.tenant === null ? null : toTenantProfile(data.tenant);
    if (typeof token !== "string" || !SESSION_TOKEN_PATTERN.test(token) || typeof login !== "string" || !GITHUB_LOGIN_PATTERN.test(login)) {
      return finish(request, "sign_in_failed");
    }
    if (data.tenant !== null && !tenant) return finish(request, "sign_in_failed");
    const response = finish(request);
    const sealed = await sealSession({ authType: "oauth", token, tenantId: tenant?.id ?? null, githubLogin: login }, secret);
    response.cookies.set(SESSION_COOKIE, sealed, sessionCookieOptions());
    return response;
  } catch (error) {
    const name = error instanceof Error ? error.name : "Error";
    console.error(`patchpr-web GitHub sign-in failed (${error instanceof ConfigError ? "configuration" : name})`);
    return finish(request, "unavailable");
  }
}
