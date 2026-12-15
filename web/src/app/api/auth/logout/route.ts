import { NextResponse, type NextRequest } from "next/server";

import { clearSession, isCrossSiteMutation, jsonError, sessionSecret, upstream } from "@/server/bff";
import { SESSION_COOKIE, openSession } from "@/server/session";

export async function POST(request: NextRequest) {
  // Same Origin rule as every other mutation (prevents cross-site forced logout).
  if (isCrossSiteMutation(request)) return jsonError(403, "Cross-site request refused.");
  const token = request.cookies.get(SESSION_COOKIE)?.value;
  try {
    const session = await openSession(token, sessionSecret());
    // GitHub sign-ins are revoked server-side too (deletes the session and its sealed GitHub token).
    if (session?.authType === "oauth") await upstream("/auth/logout", session.token, { method: "POST", timeoutMs: 10_000 });
  } catch (error) {
    // Best effort: the cookie is cleared regardless; the API session also expires within 24 h.
    console.error(`patchpr-web upstream logout failed (${error instanceof Error ? error.name : "Error"})`);
  }
  return clearSession(NextResponse.json({ ok: true }));
}
