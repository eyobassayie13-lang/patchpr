import { NextRequest } from "next/server";
import { describe, expect, it } from "vitest";

import { isCrossSiteMutation, upstreamError } from "./bff";
import { clientId, FixedWindowLimiter } from "./rate-limit";
import { isProvider, isSafeId, pickStrings } from "./validate";

function request(method: string, headers: Record<string, string> = {}) {
  return new NextRequest("http://localhost:3000/api/keys/groq", { method, headers });
}

describe("CSRF / Origin validation", () => {
  it("refuses state-changing requests from another origin", () => {
    for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
      expect(isCrossSiteMutation(request(method, { origin: "https://evil.example" }))).toBe(true);
    }
    expect(isCrossSiteMutation(request("POST", { origin: "http://localhost:3001" }))).toBe(true); // other port
    expect(isCrossSiteMutation(request("POST", { origin: "null" }))).toBe(true);
  });

  it("refuses mutations with no Origin unless Sec-Fetch-Site says same-origin", () => {
    expect(isCrossSiteMutation(request("POST"))).toBe(true);
    expect(isCrossSiteMutation(request("DELETE", { "sec-fetch-site": "cross-site" }))).toBe(true);
    expect(isCrossSiteMutation(request("DELETE", { "sec-fetch-site": "same-origin" }))).toBe(false);
  });

  it("allows same-origin mutations and all reads", () => {
    expect(isCrossSiteMutation(request("DELETE", { origin: "http://localhost:3000" }))).toBe(false);
    expect(isCrossSiteMutation(request("GET", { origin: "https://evil.example" }))).toBe(false);
    expect(isCrossSiteMutation(request("GET"))).toBe(false);
  });
});

describe("upstream error mapping", () => {
  it("clears the session cookie when the API answers 401", () => {
    const response = upstreamError({ status: 401, data: { detail: "Invalid Bearer token" } });
    expect(response.status).toBe(401);
    const cookie = response.headers.get("set-cookie") ?? "";
    expect(cookie).toMatch(/patchpr_session=;/);
    expect(cookie).toMatch(/Max-Age=0/i);
  });

  it("keeps database_busy retryable and hides other upstream 5xx as 502", async () => {
    const busy = upstreamError({ status: 503, data: { error: "database_busy" } });
    expect(busy.status).toBe(503);
    expect(busy.headers.get("retry-after")).toBe("5");
    expect((await busy.json()).error).toMatch(/busy/);
    const crash = upstreamError({ status: 500, data: { detail: "Traceback (most recent call last): File /app/x.py" } });
    expect(crash.status).toBe(502);
    expect(JSON.stringify(await crash.json())).not.toMatch(/Traceback|\/app\//);
  });
});

describe("login rate limiter", () => {
  it("allows `limit` attempts per window, then refuses until the window resets", () => {
    const limiter = new FixedWindowLimiter(3, 60_000);
    const t = 1_000_000;
    expect([1, 2, 3].map(() => limiter.check("1.2.3.4", t).allowed)).toEqual([true, true, true]);
    const blocked = limiter.check("1.2.3.4", t + 1000);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBe(59);
    expect(limiter.check("5.6.7.8", t).allowed).toBe(true); // other clients unaffected
    expect(limiter.check("1.2.3.4", t + 60_000).allowed).toBe(true);
  });

  it("stays bounded in memory", () => {
    const limiter = new FixedWindowLimiter(1, 60_000, 100);
    for (let i = 0; i < 1000; i++) limiter.check(`client-${i}`, 0);
    expect((limiter as unknown as { hits: Map<string, unknown> }).hits.size).toBeLessThanOrEqual(100);
  });

  it("identifies clients by the first forwarded address", () => {
    expect(clientId(new Headers({ "x-forwarded-for": "203.0.113.9, 10.0.0.1" }))).toBe("203.0.113.9");
    expect(clientId(new Headers({ "x-real-ip": "198.51.100.2" }))).toBe("198.51.100.2");
    expect(clientId(new Headers())).toBe("unknown");
  });
});

describe("input validation", () => {
  it("validates path segments and body fields", () => {
    for (const provider of ["groq", "gemini", "openai", "anthropic", "openrouter"]) expect(isProvider(provider)).toBe(true);
    for (const bad of ["foo", "OpenAI", "", "groq/../x", "constructor"]) expect(isProvider(bad)).toBe(false);
    expect(isSafeId("688eee15-5217-43c4-9ad2-b3be22ab06ad")).toBe(true);
    for (const bad of ["../keys", "a/b", "", "x".repeat(129), "id?x=1"]) expect(isSafeId(bad)).toBe(false);
    expect(pickStrings({ full_name: " acme/api ", extra: "x", spec_path: "  ", n: 1 }, ["full_name", "spec_path", "n"])).toEqual({
      full_name: "acme/api",
    });
  });
});
