import { NextResponse, type NextRequest } from "next/server";

import { githubOAuthClientId } from "@/server/bff";
import { clientId, loginLimiter } from "@/server/rate-limit";
import { OAUTH_STATE_COOKIE, newOAuthState, oauthStateCookieOptions } from "@/server/session";

const GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize";

function backHome(request: NextRequest, reason: string): NextResponse {
  return NextResponse.redirect(new URL(`/?auth_error=${reason}`, request.nextUrl.origin), 303);
}

/** Starts GitHub sign-in: a fresh `state` in a short-lived HttpOnly cookie, then GitHub. */
export async function GET(request: NextRequest) {
  const githubClientId = githubOAuthClientId();
  if (!githubClientId) return backHome(request, "github_disabled");
  if (!loginLimiter.check(clientId(request.headers)).allowed) return backHome(request, "rate_limited");

  const state = newOAuthState();
  const authorize = new URL(GITHUB_AUTHORIZE_URL);
  authorize.searchParams.set("client_id", githubClientId);
  authorize.searchParams.set("redirect_uri", `${request.nextUrl.origin}/api/auth/github/callback`);
  authorize.searchParams.set("state", state);
  const response = NextResponse.redirect(authorize, 303);
  response.cookies.set(OAUTH_STATE_COOKIE, state, oauthStateCookieOptions());
  response.headers.set("Cache-Control", "no-store");
  return response;
}
