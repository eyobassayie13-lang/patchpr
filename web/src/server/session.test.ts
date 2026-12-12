import { describe, expect, it } from "vitest";

import { SESSION_TTL_SECONDS, openSession, sealSession, sessionCookieOptions } from "./session";

const SECRET = "test-session-secret-0123456789abcdef-0123456789"; // fake, >= 32 bytes
const OTHER = "another-session-secret-0123456789abcdef-012345";
const SESSION = { tenantId: "11111111-2222-3333-4444-555555555555", apiKey: "ppr_tnt_" + "a".repeat(32) };
const NOW = 1_800_000_000;

// Seals an arbitrary payload exactly as session.ts does (same HKDF/AES-GCM/AAD parameters), to
// prove that a correctly encrypted but invalid payload is still rejected.
async function sealRaw(payload: unknown, secret = SECRET): Promise<string> {
  const enc = new TextEncoder();
  const material = await crypto.subtle.importKey("raw", enc.encode(secret), "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: enc.encode("patchpr-web"), info: enc.encode("patchpr-web session cookie v1") },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode("patchpr_session:v1") }, key, enc.encode(JSON.stringify(payload))),
  );
  const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");
  return `v1.${b64(iv)}.${b64(ct)}`;
}

function flip(token: string, part: number, index = 2): string {
  const parts = token.split(".");
  const chars = parts[part].split("");
  chars[index] = chars[index] === "A" ? "B" : "A";
  parts[part] = chars.join("");
  return parts.join(".");
}

describe("session cookie crypto", () => {
  it("round-trips tenantId and apiKey", async () => {
    const token = await sealSession(SESSION, SECRET, NOW);
    expect(await openSession(token, SECRET, NOW + 60)).toEqual(SESSION);
  });

  it("does not contain the key in clear text and differs on every seal (random IV)", async () => {
    const a = await sealSession(SESSION, SECRET, NOW);
    const b = await sealSession(SESSION, SECRET, NOW);
    expect(a).not.toContain("ppr_tnt_");
    expect(a).not.toContain(SESSION.tenantId);
    expect(a).not.toBe(b);
    expect(a.startsWith("v1.")).toBe(true);
  });

  it("rejects a tampered ciphertext or IV", async () => {
    const token = await sealSession(SESSION, SECRET, NOW);
    expect(await openSession(flip(token, 2), SECRET, NOW)).toBeNull();
    expect(await openSession(flip(token, 1), SECRET, NOW)).toBeNull();
    expect(await openSession(token.slice(0, -2), SECRET, NOW)).toBeNull();
  });

  it("rejects a token sealed with a different secret", async () => {
    const token = await sealSession(SESSION, OTHER, NOW);
    expect(await openSession(token, SECRET, NOW)).toBeNull();
  });

  it("expires after 24 hours, enforced server-side from the sealed exp", async () => {
    expect(SESSION_TTL_SECONDS).toBe(24 * 60 * 60);
    const token = await sealSession(SESSION, SECRET, NOW);
    expect(await openSession(token, SECRET, NOW + SESSION_TTL_SECONDS - 1)).toEqual(SESSION);
    expect(await openSession(token, SECRET, NOW + SESSION_TTL_SECONDS)).toBeNull();
    expect(await openSession(token, SECRET, NOW + 30 * 24 * 3600)).toBeNull();
  });

  it("sanity-checks the helper: a valid raw payload opens", async () => {
    expect(await openSession(await sealRaw({ ...SESSION, exp: NOW + 60 }), SECRET, NOW)).toEqual(SESSION);
  });

  it("rejects correctly encrypted but invalid payloads", async () => {
    const exp = NOW + 3600;
    const bad: unknown[] = [
      null,
      "string",
      [SESSION.tenantId, SESSION.apiKey, exp],
      { tenantId: SESSION.tenantId, apiKey: SESSION.apiKey }, // no exp
      { ...SESSION, exp: String(exp) },
      { ...SESSION, exp: exp + 0.5 },
      { ...SESSION, exp: NOW - 1 }, // expired
      { ...SESSION, exp: NOW + SESSION_TTL_SECONDS + 3600 }, // longer than any issued session
      { ...SESSION, exp, extra: true }, // unexpected key
      { ...SESSION, apiKey: "ppr_admin_" + "a".repeat(32), exp }, // not a tenant key
      { ...SESSION, apiKey: "", exp },
      { ...SESSION, apiKey: 123, exp },
      { ...SESSION, tenantId: "../admin", exp },
      { ...SESSION, tenantId: "", exp },
    ];
    for (const payload of bad) {
      expect(await openSession(await sealRaw(payload), SECRET, NOW), JSON.stringify(payload)).toBeNull();
    }
  });

  it("refuses to seal an invalid session", async () => {
    await expect(sealSession({ tenantId: "t1", apiKey: "not-a-key" }, SECRET, NOW)).rejects.toThrow(/invalid session/);
  });

  it("rejects malformed and empty tokens", async () => {
    for (const bad of ["", "v1", "v1..", "v2.AAAA.BBBB", "v1.!!!!.????", "v1.AAAA.BBBB", null, undefined]) {
      expect(await openSession(bad, SECRET, NOW)).toBeNull();
    }
  });

  it("refuses a secret shorter than 32 bytes", async () => {
    await expect(sealSession(SESSION, "too-short", NOW)).rejects.toThrow(/at least 32 bytes/);
  });

  it("uses HttpOnly, SameSite=Lax, Path=/ cookies", () => {
    const options = sessionCookieOptions();
    expect(options).toMatchObject({ httpOnly: true, sameSite: "lax", path: "/", maxAge: SESSION_TTL_SECONDS });
    expect(sessionCookieOptions(0).maxAge).toBe(0);
  });
});
