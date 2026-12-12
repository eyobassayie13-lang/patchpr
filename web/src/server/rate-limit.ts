// Fixed-window, in-memory limiter for sign-in attempts. It is per server instance, so on
// serverless/multi-instance hosts treat it as a first line only and add a platform rule (e.g. a
// WAF rate limit on POST /api/auth/login). Submitted keys are never stored here: only client ids.

export interface RateLimitResult {
  allowed: boolean;
  retryAfterSeconds: number;
}

export class FixedWindowLimiter {
  private readonly hits = new Map<string, { count: number; resetAt: number }>();

  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
    private readonly maxClients = 10_000,
  ) {}

  check(clientId: string, now: number = Date.now()): RateLimitResult {
    let entry = this.hits.get(clientId);
    if (!entry || entry.resetAt <= now) {
      if (!entry && this.hits.size >= this.maxClients) this.prune(now);
      entry = { count: 0, resetAt: now + this.windowMs };
      this.hits.set(clientId, entry);
    }
    entry.count += 1;
    const retryAfterSeconds = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
    return { allowed: entry.count <= this.limit, retryAfterSeconds };
  }

  private prune(now: number): void {
    for (const [id, entry] of this.hits) if (entry.resetAt <= now) this.hits.delete(id);
    // Still full (many live clients): drop the oldest entries rather than grow without bound.
    while (this.hits.size >= this.maxClients) {
      const oldest = this.hits.keys().next().value;
      if (oldest === undefined) break;
      this.hits.delete(oldest);
    }
  }
}

/** Client id from the proxy's forwarding headers (set by Vercel/most hosts), else "unknown". */
export function clientId(headers: Headers): string {
  const forwarded = headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  return forwarded || headers.get("x-real-ip")?.trim() || "unknown";
}

/** 10 sign-in attempts per client per 15 minutes. */
export const loginLimiter = new FixedWindowLimiter(10, 15 * 60 * 1000);
