import { NextResponse, type NextRequest } from "next/server";

import { githubInstallUrl, githubOAuthClientId } from "@/server/bff";

/** Public sign-in options for the browser. Contains no secret (the client id is public anyway). */
export async function GET(request: NextRequest) {
  // Reading the request makes this handler dynamic, so the server env is read per request and
  // never baked in at build time.
  void request.headers.get("accept");
  return NextResponse.json(
    { githubOAuthEnabled: githubOAuthClientId() !== null, installUrl: githubInstallUrl() },
    { headers: { "Cache-Control": "no-store" } },
  );
}
