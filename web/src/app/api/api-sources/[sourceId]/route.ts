import { NextResponse, type NextRequest } from "next/server";

import { noStore } from "@/server/api-sources";
import { jsonError, upstream, upstreamError, withSession } from "@/server/bff";
import { isSafeId } from "@/server/validate";

/** Deletes an API source and every client repository subscribed to it. */
export async function DELETE(request: NextRequest, { params }: { params: Promise<{ sourceId: string }> }) {
  const { sourceId } = await params;
  return noStore(
    await withSession(request, async (session) => {
      if (!isSafeId(sourceId)) return jsonError(400, "Invalid API source id.");
      const result = await upstream(
        `/tenants/${encodeURIComponent(session.tenantId)}/api-sources/${encodeURIComponent(sourceId)}`,
        session.apiKey,
        { method: "DELETE" },
      );
      if (result.status !== 200) return upstreamError(result);
      return NextResponse.json({ deleted: true, id: sourceId });
    }),
  );
}
