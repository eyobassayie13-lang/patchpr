import { NextResponse, type NextRequest } from "next/server";

import { UpstreamFormatError, jsonError, readJsonBody, sessionSecret, upstream, upstreamError, withAnySession } from "@/server/bff";
import { isInstallationId } from "@/server/github";
import { SESSION_COOKIE, sealSession, sessionCookieOptions } from "@/server/session";
import { toTenantProfile } from "@/server/tenant";

/**
 * Connects the GitHub sign-in to one of the user's installations. The API re-checks the
 * installation against GitHub with the user's own token; on success the session cookie is
 * re-sealed with the tenant id (same ppr_ses_ token). CSRF: Origin-checked by withAnySession.
 */
export async function POST(request: NextRequest) {
  return withAnySession(request, async (session) => {
    if (session.authType !== "oauth") return jsonError(409, "Sign in with GitHub to connect an installation.", "github_session_required");
    const body = await readJsonBody(request);
    const installationId = body?.installation_id;
    if (!isInstallationId(installationId)) return jsonError(400, "Choose an installation.");
    const secret = sessionSecret();
    const result = await upstream("/auth/github/link-installation", session.token, {
      method: "POST",
      body: { installation_id: installationId },
    });
    if (result.status !== 200) return upstreamError(result);
    const data = result.data as { tenant?: unknown } | null;
    const tenant = toTenantProfile(data?.tenant);
    if (!tenant) throw new UpstreamFormatError();
    const response = NextResponse.json({ tenant });
    response.cookies.set(
      SESSION_COOKIE,
      await sealSession({ ...session, tenantId: tenant.id }, secret),
      sessionCookieOptions(),
    );
    return response;
  });
}
