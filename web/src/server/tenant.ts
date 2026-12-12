// Tenant profile as shown to the browser (GET /tenants/me fields only).

import { isSafeId } from "./validate";

export interface TenantProfile {
  id: string;
  name: string;
  slug: string | null;
  github_installation_id: string | null;
  daily_job_limit: number;
  max_tokens_per_job: number;
  created_at: string;
}

export function toTenantProfile(data: unknown): TenantProfile | null {
  if (typeof data !== "object" || data === null) return null;
  const d = data as Record<string, unknown>;
  if (typeof d.id !== "string" || !isSafeId(d.id) || typeof d.name !== "string") return null;
  return {
    id: d.id,
    name: d.name,
    slug: typeof d.slug === "string" ? d.slug : null,
    github_installation_id: typeof d.github_installation_id === "string" ? d.github_installation_id : null,
    daily_job_limit: Number(d.daily_job_limit) || 0,
    max_tokens_per_job: Number(d.max_tokens_per_job) || 0,
    created_at: String(d.created_at ?? ""),
  };
}
