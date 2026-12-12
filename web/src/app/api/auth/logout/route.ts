import { NextResponse, type NextRequest } from "next/server";

import { clearSession, isCrossSiteMutation, jsonError } from "@/server/bff";

export async function POST(request: NextRequest) {
  // Same Origin rule as every other mutation (prevents cross-site forced logout).
  if (isCrossSiteMutation(request)) return jsonError(403, "Cross-site request refused.");
  return clearSession(NextResponse.json({ ok: true }));
}
