import { NextResponse, type NextRequest } from "next/server";

import { UpstreamFormatError, jsonError, upstream, upstreamError, withSession } from "@/server/bff";
import { sanitizeJobDetail } from "@/server/sanitize";
import { isSafeId } from "@/server/validate";

export async function GET(request: NextRequest, { params }: { params: Promise<{ jobId: string }> }) {
  const { jobId } = await params;
  return withSession(request, async (session) => {
    if (!isSafeId(jobId)) return jsonError(400, "Invalid job id.");
    const result = await upstream(`/jobs/${encodeURIComponent(jobId)}`, session.apiKey);
    if (result.status !== 200) return upstreamError(result);
    if (typeof result.data !== "object" || result.data === null) throw new UpstreamFormatError();
    return NextResponse.json(sanitizeJobDetail(result.data));
  });
}
