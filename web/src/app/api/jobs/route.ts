import { NextResponse, type NextRequest } from "next/server";

import { UpstreamFormatError, jsonError, readJsonBody, upstream, upstreamError, withSession } from "@/server/bff";
import { pickPullRequest, sanitizeJob, sanitizeJobList, type Json } from "@/server/sanitize";
import { pickStrings } from "@/server/validate";

const JOB_STATUSES = new Set([
  "pending", "queued", "running", "verified", "pr_created", "needs_review", "failed", "no_changes", "no_impact",
]);
const DEFAULT_LIMIT = 25; // job history shown on the dashboard
const PR_LOOKUP_CONCURRENCY = 4;
const PR_LOOKUP_STATUSES = new Set(["pr_created", "needs_review"]);
const PR_LOOKUP_TIMEOUT_MS = 10_000;

async function mapBounded<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await fn(items[index]);
    }
  });
  await Promise.all(workers);
  return results;
}

export async function GET(request: NextRequest) {
  return withSession(request, async (session) => {
    const query = new URLSearchParams();
    const status = request.nextUrl.searchParams.get("status");
    if (status && JOB_STATUSES.has(status)) query.set("status", status);
    const limit = Number(request.nextUrl.searchParams.get("limit"));
    query.set("limit", String(Number.isInteger(limit) && limit >= 1 && limit <= 100 ? limit : DEFAULT_LIMIT));
    const cursor = request.nextUrl.searchParams.get("cursor");
    if (cursor && /^[A-Za-z0-9_=:.+/-]{1,512}$/.test(cursor)) query.set("cursor", cursor);

    const result = await upstream(`/jobs?${query.toString()}`, session.apiKey);
    if (result.status !== 200) return upstreamError(result);
    if (typeof result.data !== "object" || result.data === null || !Array.isArray((result.data as Json).jobs)) {
      throw new UpstreamFormatError();
    }
    const list = sanitizeJobList(result.data);

    // The list endpoint has no PR link: look it up only for pr_created jobs and needs_review jobs
    // (which may have a draft PR) on this page, a few at a time. A failed lookup marks that one job
    // (pull_request_error) instead of failing the list.
    const jobs: Json[] = await mapBounded(list.jobs, PR_LOOKUP_CONCURRENCY, async (job) => {
      if (!PR_LOOKUP_STATUSES.has(String(job.status)) || typeof job.id !== "string") return { ...job, pull_request: null };
      try {
        const detail = await upstream(`/jobs/${encodeURIComponent(job.id)}`, session.apiKey, {
          timeoutMs: PR_LOOKUP_TIMEOUT_MS,
        });
        if (detail.status !== 200) return { ...job, pull_request: null, pull_request_error: true };
        return { ...job, pull_request: pickPullRequest((detail.data as Json | null)?.pull_request) };
      } catch {
        return { ...job, pull_request: null, pull_request_error: true };
      }
    });
    return NextResponse.json({ jobs, count: jobs.length, next_cursor: list.next_cursor });
  });
}

export async function POST(request: NextRequest) {
  return withSession(request, async (session) => {
    const body = await readJsonBody(request);
    const fields = body
      ? pickStrings(body, ["repo_slug", "old_spec_source", "new_spec_source", "base_branch", "test_cmd", "delivery_id"])
      : {};
    if (!fields.repo_slug || !fields.old_spec_source || !fields.new_spec_source) {
      return jsonError(400, "Repository, old spec URL and new spec URL are required.");
    }
    const result = await upstream("/jobs", session.apiKey, { method: "POST", body: fields });
    if (result.status !== 202 && result.status !== 200) return upstreamError(result);
    return NextResponse.json({ job: sanitizeJob(result.data), duplicate: result.status === 200 }, { status: 202 });
  });
}
