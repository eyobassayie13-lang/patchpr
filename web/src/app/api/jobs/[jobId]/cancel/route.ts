import { NextResponse, type NextRequest } from "next/server";

import { jsonError, upstream, upstreamError, withSession } from "@/server/bff";
import { sanitizeJob } from "@/server/sanitize";
import { isSafeId } from "@/server/validate";

/** Cancels a pending or queued job; the API answers 409 for any other state. */
export async function POST(request: NextRequest, { params }: { params: Promise<{ jobId: string }> }) {
  const { jobId } = await params;
  return withSession(request, async (session) => {
    if (!isSafeId(jobId)) return jsonError(400, "Invalid job id.");
    const result = await upstream(`/jobs/${encodeURIComponent(jobId)}/cancel`, session.apiKey, { method: "POST" });
    if (result.status !== 200) return upstreamError(result);
    return NextResponse.json({ job: sanitizeJob(result.data) });
  });
}
