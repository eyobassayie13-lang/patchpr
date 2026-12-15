import { NextResponse, type NextRequest } from "next/server";

import { buildCreateSourceBody, noStore, sanitizeSource, sanitizeSourceList } from "@/server/api-sources";
import { UpstreamFormatError, jsonError, readJsonBody, upstream, upstreamError, withSession } from "@/server/bff";

/** Lists the workspace's API sources, each with its subscribed client repositories. */
export async function GET(request: NextRequest) {
  return noStore(
    await withSession(request, async (session) => {
      const result = await upstream(`/tenants/${encodeURIComponent(session.tenantId)}/api-sources`, session.apiKey);
      if (result.status !== 200) return upstreamError(result);
      const sources = sanitizeSourceList(result.data);
      if (!sources) throw new UpstreamFormatError();
      return NextResponse.json({ sources });
    }),
  );
}

/** Creates a GitHub-repository (202, pending verification) or hosted-URL (201) API source. */
export async function POST(request: NextRequest) {
  return noStore(
    await withSession(request, async (session) => {
      const built = buildCreateSourceBody(await readJsonBody(request));
      if (!built.ok) return jsonError(400, built.error);
      const result = await upstream(`/tenants/${encodeURIComponent(session.tenantId)}/api-sources`, session.apiKey, {
        method: "POST",
        body: built.body,
      });
      if (result.status !== 201 && result.status !== 202) return upstreamError(result);
      const source = sanitizeSource(result.data);
      if (!source) throw new UpstreamFormatError();
      return NextResponse.json({ source }, { status: result.status });
    }),
  );
}
