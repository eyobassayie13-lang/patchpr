import { NextResponse, type NextRequest } from "next/server";

import { UpstreamFormatError, jsonError, readJsonBody, upstream, upstreamError, withSession } from "@/server/bff";
import { sanitizeArray, sanitizeRepository } from "@/server/sanitize";
import { pickStrings } from "@/server/validate";

export async function GET(request: NextRequest) {
  return withSession(request, async (session) => {
    const result = await upstream(`/tenants/${encodeURIComponent(session.tenantId)}/repositories`, session.apiKey);
    if (result.status !== 200) return upstreamError(result);
    const repositories = sanitizeArray(result.data, sanitizeRepository);
    if (!repositories) throw new UpstreamFormatError();
    return NextResponse.json({ repositories });
  });
}

export async function POST(request: NextRequest) {
  return withSession(request, async (session) => {
    const body = await readJsonBody(request);
    const fields = body ? pickStrings(body, ["full_name", "target_repo", "spec_path", "base_branch", "test_cmd"]) : {};
    if (!fields.full_name) return jsonError(400, "Repository (owner/name) is required.");
    const result = await upstream(`/tenants/${encodeURIComponent(session.tenantId)}/repositories`, session.apiKey, {
      method: "POST",
      body: fields,
    });
    if (result.status !== 202 && result.status !== 200) return upstreamError(result);
    return NextResponse.json({ repository: sanitizeRepository(result.data) }, { status: 202 });
  });
}
