import { NextResponse, type NextRequest } from "next/server";

import { UpstreamFormatError, jsonError, upstream, upstreamError, withAnySession } from "@/server/bff";
import { toInstallations } from "@/server/github";

/** GitHub App installations that GitHub lists for the signed-in GitHub user. */
export async function GET(request: NextRequest) {
  return withAnySession(request, async (session) => {
    if (session.authType !== "oauth") return jsonError(409, "Sign in with GitHub to list installations.", "github_session_required");
    const result = await upstream("/auth/github/installations", session.token);
    if (result.status !== 200) return upstreamError(result);
    const parsed = toInstallations(result.data);
    if (!parsed) throw new UpstreamFormatError();
    return NextResponse.json(parsed);
  });
}
