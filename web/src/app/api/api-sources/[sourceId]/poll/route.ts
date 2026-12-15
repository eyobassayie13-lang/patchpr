import { NextResponse, type NextRequest } from "next/server";

import { noStore } from "@/server/api-sources";
import { jsonError, upstream, upstreamError, withSession } from "@/server/bff";
import { isSafeId } from "@/server/validate";

/** Asks the worker to poll a hosted-URL source on its next cycle (400 for GitHub sources). */
export async function POST(request: NextRequest, { params }: { params: Promise<{ sourceId: string }> }) {
  const { sourceId } = await params;
  return noStore(
    await withSession(request, async (session) => {
      if (!isSafeId(sourceId)) return jsonError(400, "Invalid API source id.");
      const result = await upstream(
        `/tenants/${encodeURIComponent(session.tenantId)}/api-sources/${encodeURIComponent(sourceId)}/poll`,
        session.apiKey,
        { method: "POST" },
      );
      if (result.status !== 202) return upstreamError(result);
      const data = typeof result.data === "object" && result.data !== null ? (result.data as Record<string, unknown>) : {};
      return NextResponse.json(
        {
          status: "poll_requested",
          id: sourceId,
          poll_requested_at: typeof data.poll_requested_at === "string" ? data.poll_requested_at : null,
        },
        { status: 202 },
      );
    }),
  );
}
