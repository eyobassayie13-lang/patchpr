import { NextResponse, type NextRequest } from "next/server";

import { jsonError, readJsonBody, upstream, upstreamError, withSession } from "@/server/bff";
import { sanitizeKey } from "@/server/sanitize";
import { isProvider, pickStrings, PROVIDERS } from "@/server/validate";

type Context = { params: Promise<{ provider: string }> };

const UNKNOWN_PROVIDER = `Provider must be one of: ${PROVIDERS.join(", ")}.`;

export async function PUT(request: NextRequest, { params }: Context) {
  const { provider } = await params;
  return withSession(request, async (session) => {
    if (!isProvider(provider)) return jsonError(400, UNKNOWN_PROVIDER);
    const body = await readJsonBody(request);
    const fields = body ? pickStrings(body, ["api_key", "model"]) : {};
    if (!fields.api_key) return jsonError(400, "API key is required.");
    const result = await upstream(
      `/tenants/${encodeURIComponent(session.tenantId)}/keys/${provider}`,
      session.apiKey,
      { method: "PUT", body: fields },
    );
    if (result.status !== 200) return upstreamError(result);
    return NextResponse.json({ key: sanitizeKey(result.data) });
  });
}

export async function DELETE(request: NextRequest, { params }: Context) {
  const { provider } = await params;
  return withSession(request, async (session) => {
    if (!isProvider(provider)) return jsonError(400, UNKNOWN_PROVIDER);
    const result = await upstream(
      `/tenants/${encodeURIComponent(session.tenantId)}/keys/${provider}`,
      session.apiKey,
      { method: "DELETE" },
    );
    if (result.status !== 200) return upstreamError(result);
    return NextResponse.json({ deleted: true, provider });
  });
}
