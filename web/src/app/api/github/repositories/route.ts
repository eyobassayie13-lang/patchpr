import { NextResponse, type NextRequest } from "next/server";

import { UpstreamFormatError, jsonError, upstream, upstreamError, withSession } from "@/server/bff";
import { toRepositories } from "@/server/github";

/** Repositories of the workspace's installation, for the repository pickers (GitHub sign-in only). */
export async function GET(request: NextRequest) {
  return withSession(request, async (session) => {
    if (session.authType !== "oauth") return jsonError(409, "Repository lists need a GitHub sign-in.", "github_session_required");
    const result = await upstream("/auth/github/repositories", session.apiKey);
    if (result.status !== 200) return upstreamError(result);
    const repositories = toRepositories(result.data);
    if (!repositories) throw new UpstreamFormatError();
    return NextResponse.json({ repositories });
  });
}
