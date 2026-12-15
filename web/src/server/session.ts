// Encrypted session cookie (AES-256-GCM via Web Crypto, so it runs on Node and Workers alike).
//
// The cookie holds one sign-in: either a tenant workspace key (`ppr_tnt_…`, invite sign-in) or a
// GitHub sign-in session token (`ppr_ses_…`, opaque, revocable server-side). It is HttpOnly, so
// browser JavaScript can never read the token; the token leaves this server only as an
// Authorization header to the PatchPR API. The GitHub token itself never reaches this app.
// Never log a session or its token.

export const SESSION_COOKIE = "patchpr_session";
export const SESSION_TTL_SECONDS = 24 * 60 * 60; // enforced from `exp` inside the sealed payload too

/** Tenant API keys as issued by POST /tenants. Admin keys never match. */
export const TENANT_KEY_PATTERN = /^ppr_tnt_[A-Za-z0-9]{8,128}$/;
/** GitHub sign-in session tokens as issued by POST /auth/github/exchange. */
export const SESSION_TOKEN_PATTERN = /^ppr_ses_[A-Za-z0-9]{16,128}$/;
/** GitHub login names: alphanumerics and single hyphens, at most 39 characters. */
export const GITHUB_LOGIN_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const TENANT_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
const CLOCK_SKEW_SECONDS = 60;

const VERSION = "v1";
const AAD = new TextEncoder().encode(`${SESSION_COOKIE}:${VERSION}`);
const HKDF_INFO = new TextEncoder().encode("patchpr-web session cookie v1");
const HKDF_SALT = new TextEncoder().encode("patchpr-web");
const MIN_SECRET_BYTES = 32;

export type AuthType = "oauth" | "tenant_key";

/**
 * tenant_key: an invite key, always bound to its tenant.
 * oauth: a GitHub sign-in; tenantId is null until a GitHub App installation is linked.
 */
export type Session =
  | { authType: "tenant_key"; token: string; tenantId: string }
  | { authType: "oauth"; token: string; tenantId: string | null; githubLogin: string };

/** What tenant-scoped route handlers receive: a tenant id and the Bearer token for it. */
export interface TenantSession {
  tenantId: string;
  apiKey: string;
  authType: AuthType;
}

const isTenantId = (v: unknown): v is string => typeof v === "string" && TENANT_ID_PATTERN.test(v);

function isValidSession(value: unknown): value is Session {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  if (v.authType === "tenant_key") {
    return typeof v.token === "string" && TENANT_KEY_PATTERN.test(v.token) && isTenantId(v.tenantId) && v.githubLogin === undefined;
  }
  if (v.authType === "oauth") {
    return (
      typeof v.token === "string" &&
      SESSION_TOKEN_PATTERN.test(v.token) &&
      (v.tenantId === null || isTenantId(v.tenantId)) &&
      typeof v.githubLogin === "string" &&
      GITHUB_LOGIN_PATTERN.test(v.githubLogin)
    );
  }
  return false;
}

function toSession(v: Session): Session {
  return v.authType === "oauth"
    ? { authType: "oauth", token: v.token, tenantId: v.tenantId, githubLogin: v.githubLogin }
    : { authType: "tenant_key", token: v.token, tenantId: v.tenantId };
}

/** Strict check of a decrypted payload: exact keys, well-formed values, unexpired, sane expiry. */
function parsePayload(value: unknown, nowSeconds: number): Session | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const payload = value as Record<string, unknown>;
  const keys = Object.keys(payload).sort().join(",");
  let session: Session | null = null;
  if (keys === "apiKey,exp,tenantId") {
    // Cookies sealed before GitHub sign-in existed: { tenantId, apiKey } with a tenant key.
    const legacy = { authType: "tenant_key", token: payload.apiKey, tenantId: payload.tenantId };
    session = isValidSession(legacy) ? legacy : null;
  } else if (
    (keys === "authType,exp,tenantId,token" && payload.authType === "tenant_key") ||
    (keys === "authType,exp,githubLogin,tenantId,token" && payload.authType === "oauth")
  ) {
    session = isValidSession(payload) ? payload : null;
  }
  if (!session) return null;
  const exp = payload.exp;
  if (typeof exp !== "number" || !Number.isSafeInteger(exp)) return null;
  if (exp <= nowSeconds) return null; // expired
  if (exp > nowSeconds + SESSION_TTL_SECONDS + CLOCK_SKEW_SECONDS) return null; // longer than any session we issue
  return toSession(session);
}

const keyCache = new Map<string, Promise<CryptoKey>>();

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("invalid base64url");
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function deriveKey(secret: string): Promise<CryptoKey> {
  const secretBytes = new TextEncoder().encode(secret);
  if (secretBytes.length < MIN_SECRET_BYTES) {
    throw new Error(`SESSION_SECRET must be at least ${MIN_SECRET_BYTES} bytes`);
  }
  let key = keyCache.get(secret);
  if (!key) {
    key = crypto.subtle
      .importKey("raw", secretBytes, "HKDF", false, ["deriveKey"])
      .then((material) =>
        crypto.subtle.deriveKey(
          { name: "HKDF", hash: "SHA-256", salt: HKDF_SALT, info: HKDF_INFO },
          material,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"],
        ),
      );
    keyCache.set(secret, key);
  }
  return key;
}

export async function sealSession(
  session: Session,
  secret: string,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): Promise<string> {
  if (!isValidSession(session)) throw new Error("refusing to seal an invalid session");
  const payload = { ...toSession(session), exp: nowSeconds + SESSION_TTL_SECONDS };
  const key = await deriveKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: AAD },
    key,
    new TextEncoder().encode(JSON.stringify(payload)),
  );
  return `${VERSION}.${toBase64Url(iv)}.${toBase64Url(new Uint8Array(ciphertext))}`;
}

/** Returns the session, or null for anything missing, tampered, expired or malformed. */
export async function openSession(
  token: string | undefined | null,
  secret: string,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): Promise<Session | null> {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== VERSION) return null;
  try {
    const iv = fromBase64Url(parts[1]);
    const ciphertext = fromBase64Url(parts[2]);
    if (iv.length !== 12 || ciphertext.length < 17) return null;
    const key = await deriveKey(secret);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: AAD },
      key,
      ciphertext,
    );
    return parsePayload(JSON.parse(new TextDecoder().decode(plaintext)), nowSeconds);
  } catch {
    return null; // wrong key, tampered ciphertext or IV, bad JSON
  }
}

export function sessionCookieOptions(maxAge: number = SESSION_TTL_SECONDS) {
  return {
    httpOnly: true,
    sameSite: "lax" as const,
    path: "/",
    secure: process.env.NODE_ENV === "production",
    maxAge,
  };
}

// --- GitHub sign-in CSRF state ------------------------------------------------------------------

export const OAUTH_STATE_COOKIE = "patchpr_oauth_state";
export const OAUTH_STATE_TTL_SECONDS = 600;
const OAUTH_STATE_PATTERN = /^[0-9a-f]{64}$/;

/** 32 random bytes as hex: the OAuth `state` parameter, mirrored in a short-lived cookie. */
export function newOAuthState(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Constant-time comparison of the `state` query parameter with the state cookie. */
export function oauthStatesMatch(fromQuery: string | null | undefined, fromCookie: string | null | undefined): boolean {
  if (!fromQuery || !fromCookie) return false;
  if (!OAUTH_STATE_PATTERN.test(fromQuery) || !OAUTH_STATE_PATTERN.test(fromCookie)) return false;
  let diff = 0;
  for (let i = 0; i < fromQuery.length; i++) diff |= fromQuery.charCodeAt(i) ^ fromCookie.charCodeAt(i);
  return diff === 0;
}

export function oauthStateCookieOptions(maxAge: number = OAUTH_STATE_TTL_SECONDS) {
  return { ...sessionCookieOptions(maxAge) };
}
