import { NextResponse, type NextRequest } from "next/server";

import {
  handleFailure,
  isCrossSiteMutation,
  jsonError,
  readJsonBody,
  sessionSecret,
  upstream,
  upstreamError,
} from "@/server/bff";
import { clientId, loginLimiter } from "@/server/rate-limit";
import { SESSION_COOKIE, TENANT_KEY_PATTERN, sealSession, sessionCookieOptions } from "@/server/session";
import { toTenantProfile } from "@/server/tenant";

// The submitted key is never logged and never echoed: the response carries only the tenant
// profile, and the key leaves this server only inside the encrypted cookie and as a Bearer header.
export async function POST(request: NextRequest) {
  if (isCrossSiteMutation(request)) return jsonError(403, "Cross-site request refused.");
  const limit = loginLimiter.check(clientId(request.headers));
  if (!limit.allowed) {
    const response = jsonError(429, "Too many sign-in attempts. Please wait a few minutes and try again.");
    response.headers.set("Retry-After", String(limit.retryAfterSeconds));
    return response;
  }
  const body = await readJsonBody(request);
  const apiKey = typeof body?.apiKey === "string" ? body.apiKey.trim() : "";
  // Only tenant keys are accepted: an admin key is never forwarded from this app.
  if (!TENANT_KEY_PATTERN.test(apiKey)) {
    return jsonError(400, "Enter your tenant key. It starts with ppr_tnt_.");
  }
  try {
    const secret = sessionSecret();
    const result = await upstream("/tenants/me", apiKey);
    if (result.status === 401) return jsonError(401, "This key was not accepted. Check it and try again.");
    if (result.status !== 200) return upstreamError(result);
    const tenant = toTenantProfile(result.data);
    if (!tenant) return jsonError(502, "Unexpected response from the PatchPR API. Please try again.");
    const response = NextResponse.json({ tenant });
    response.cookies.set(SESSION_COOKIE, await sealSession({ authType: "tenant_key", token: apiKey, tenantId: tenant.id }, secret), sessionCookieOptions());
    return response;
  } catch (error) {
    return handleFailure(error);
  }
}
