import { NextResponse, type NextRequest } from "next/server";

import { buildTargetBody, noStore, sanitizeTarget } from "@/server/api-sources";
import { UpstreamFormatError, jsonError, readJsonBody, upstream, upstreamError, withSession } from "@/server/bff";
import { isSafeId } from "@/server/validate";

/** Subscribes a client repository to an API source (pending until the worker verifies access). */
export async function POST(request: NextRequest, { params }: { params: Promise<{ sourceId: string }> }) {
  const { sourceId } = await params;
  return noStore(
    await withSession(request, async (session) => {
      if (!isSafeId(sourceId)) return jsonError(400, "Invalid API source id.");
      const built = buildTargetBody(await readJsonBody(request));
      if (!built.ok) return jsonError(400, built.error);
      const result = await upstream(
        `/tenants/${encodeURIComponent(session.tenantId)}/api-sources/${encodeURIComponent(sourceId)}/targets`,
        session.apiKey,
        { method: "POST", body: built.body },
      );
      if (result.status !== 202 && result.status !== 200) return upstreamError(result);
      const target = sanitizeTarget(result.data);
      if (!target) throw new UpstreamFormatError();
      return NextResponse.json({ target }, { status: 202 });
    }),
  );
}
