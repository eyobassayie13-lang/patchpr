import { NextResponse, type NextRequest } from "next/server";

import { UpstreamFormatError, upstream, upstreamError, withSession } from "@/server/bff";
import { toTenantProfile } from "@/server/tenant";

export async function GET(request: NextRequest) {
  return withSession(request, async (session) => {
    const result = await upstream("/tenants/me", session.apiKey);
    if (result.status !== 200) return upstreamError(result);
    const tenant = toTenantProfile(result.data);
    if (!tenant) throw new UpstreamFormatError();
    return NextResponse.json({ tenant });
  });
}
