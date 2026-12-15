import { NextResponse, type NextRequest } from "next/server";

import { jsonError, readJsonBody, upstream, upstreamError, withSession } from "@/server/bff";
import { sanitizeRepository } from "@/server/sanitize";
import { isSafeId } from "@/server/validate";

const MAX_TEST_CMD_LENGTH = 500;

/** Saves or clears the repository's test command. Only test_cmd is forwarded. */
export async function PATCH(request: NextRequest, { params }: { params: Promise<{ repoId: string }> }) {
  const { repoId } = await params;
  return withSession(request, async (session) => {
    if (!isSafeId(repoId)) return jsonError(400, "Invalid repository id.");
    const body = await readJsonBody(request);
    const raw = body?.test_cmd;
    if (raw !== null && typeof raw !== "string") return jsonError(400, "test_cmd must be a string or null.");
    const testCmd = typeof raw === "string" && raw.trim() ? raw.trim() : null;
    if (testCmd && testCmd.length > MAX_TEST_CMD_LENGTH) return jsonError(400, "Test command is too long.");
    const result = await upstream(
      `/tenants/${encodeURIComponent(session.tenantId)}/repositories/${encodeURIComponent(repoId)}`,
      session.apiKey,
      { method: "PATCH", body: { test_cmd: testCmd } },
    );
    if (result.status !== 200) return upstreamError(result);
    return NextResponse.json({ repository: sanitizeRepository(result.data) });
  });
}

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
