import { NextResponse, type NextRequest } from "next/server";

import { UpstreamFormatError, upstream, upstreamError, withSession } from "@/server/bff";
import { sanitizeArray, sanitizeKey } from "@/server/sanitize";

export async function GET(request: NextRequest) {
  return withSession(request, async (session) => {
    const result = await upstream(`/tenants/${encodeURIComponent(session.tenantId)}/keys`, session.apiKey);
    if (result.status !== 200) return upstreamError(result);
    // Metadata only (provider, last4, status, model, ...): the API never returns key material.
    const keys = sanitizeArray(result.data, sanitizeKey);
    if (!keys) throw new UpstreamFormatError();
    return NextResponse.json({ keys });
  });
}
