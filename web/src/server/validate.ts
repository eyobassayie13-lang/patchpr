// Input checks for values the BFF puts into upstream URL paths or forwards as bodies.

// Mirrors TENANT_PROVIDERS in patchpr/models.py.
export const PROVIDERS = ["groq", "gemini", "openai", "anthropic", "openrouter"] as const;
export type Provider = (typeof PROVIDERS)[number];

export function isProvider(value: string): value is Provider {
  return (PROVIDERS as readonly string[]).includes(value);
}

/** Opaque ids (UUIDs) from the API: letters, digits, dash, underscore only. */
export function isSafeId(value: string): boolean {
  return /^[A-Za-z0-9_-]{1,128}$/.test(value);
}

/** Copies only the listed string fields that are present and non-empty after trimming. */
export function pickStrings(body: Record<string, unknown>, fields: readonly string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const field of fields) {
    const value = body[field];
    if (typeof value === "string" && value.trim()) out[field] = value.trim();
  }
  return out;
}
