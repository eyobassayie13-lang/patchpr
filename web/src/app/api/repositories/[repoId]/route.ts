import { NextResponse, type NextRequest } from "next/server";

import { jsonError, upstream, upstreamError, withSession } from "@/server/bff";
import { isSafeId } from "@/server/validate";

export async function DELETE(request: NextRequest, { params }: { params: Promise<{ repoId: string }> }) {
  const { repoId } = await params;
  return withSession(request, async (session) => {
    if (!isSafeId(repoId)) return jsonError(400, "Invalid repository id.");
    const result = await upstream(
      `/tenants/${encodeURIComponent(session.tenantId)}/repositories/${encodeURIComponent(repoId)}`,
      session.apiKey,
      { method: "DELETE" },
    );
    if (result.status !== 200) return upstreamError(result);
    return NextResponse.json({ deleted: true, id: repoId });
  });
}
