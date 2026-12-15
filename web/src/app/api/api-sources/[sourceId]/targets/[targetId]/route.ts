import { NextResponse, type NextRequest } from "next/server";

import { buildTargetPatchBody, noStore, sanitizeTarget } from "@/server/api-sources";
import { UpstreamFormatError, jsonError, readJsonBody, upstream, upstreamError, withSession } from "@/server/bff";
import { isSafeId } from "@/server/validate";

type Params = { params: Promise<{ sourceId: string; targetId: string }> };

function targetPath(tenantId: string, sourceId: string, targetId: string): string {
  return `/tenants/${encodeURIComponent(tenantId)}/api-sources/${encodeURIComponent(sourceId)}/targets/${encodeURIComponent(targetId)}`;
}

/** Updates a subscription's test_cmd (null/blank clears it) and/or base_branch. Nothing else is forwarded. */
export async function PATCH(request: NextRequest, { params }: Params) {
  const { sourceId, targetId } = await params;
  return noStore(
    await withSession(request, async (session) => {
      if (!isSafeId(sourceId) || !isSafeId(targetId)) return jsonError(400, "Invalid id.");
      const built = buildTargetPatchBody(await readJsonBody(request));
      if (!built.ok) return jsonError(400, built.error);
      const result = await upstream(targetPath(session.tenantId, sourceId, targetId), session.apiKey, {
        method: "PATCH",
        body: built.body,
      });
      if (result.status !== 200) return upstreamError(result);
      const target = sanitizeTarget(result.data);
      if (!target) throw new UpstreamFormatError();
      return NextResponse.json({ target });
    }),
  );
}

/** Unsubscribes a client repository from the API source. */
export async function DELETE(request: NextRequest, { params }: Params) {
  const { sourceId, targetId } = await params;
  return noStore(
    await withSession(request, async (session) => {
      if (!isSafeId(sourceId) || !isSafeId(targetId)) return jsonError(400, "Invalid id.");
      const result = await upstream(targetPath(session.tenantId, sourceId, targetId), session.apiKey, {
        method: "DELETE",
      });
      if (result.status !== 200) return upstreamError(result);
      return NextResponse.json({ deleted: true, id: targetId });
    }),
  );
}
