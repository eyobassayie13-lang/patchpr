import { NextResponse, type NextRequest } from "next/server";

import { UpstreamFormatError, upstream, upstreamError, withAnySession } from "@/server/bff";
import { toTenantProfile } from "@/server/tenant";

/** The signed-in workspace (null while a GitHub sign-in has no installation) and how it signed in. */
export async function GET(request: NextRequest) {
  return withAnySession(request, async (session) => {
    const auth =
      session.authType === "oauth" ? { type: "oauth" as const, githubLogin: session.githubLogin } : { type: "tenant_key" as const };
    if (session.tenantId === null) return NextResponse.json({ tenant: null, auth });
    const result = await upstream("/tenants/me", session.token);
    if (result.status !== 200) return upstreamError(result);
    const tenant = toTenantProfile(result.data);
    if (!tenant) throw new UpstreamFormatError();
    return NextResponse.json({ tenant, auth });
  });
}
