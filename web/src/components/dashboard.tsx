"use client";

import { useState } from "react";

import { ApiSourcesCard } from "./api-sources-card";
import { api, SignedOutError, type AuthInfo, type Tenant } from "./api";
import { JobsCard } from "./jobs-card";
import { KeysCard } from "./keys-card";
import { Logo } from "./logo";
import { LegacyReposSection } from "./legacy-repos";
import { Badge, Button } from "./ui";

export function Dashboard({ tenant, auth, onTenant, onSignedOut }: {
  tenant: Tenant;
  auth: AuthInfo;
  onTenant: (tenant: Tenant) => void;
  onSignedOut: () => void;
}) {
  const [refreshKey, setRefreshKey] = useState(0);
  const [refreshing, setRefreshing] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [refreshedAt, setRefreshedAt] = useState(() => new Date());
  const [error, setError] = useState("");

  async function refresh() {
    if (refreshing) return;
    setRefreshing(true);
    setError("");
    try {
      const result = await api<{ tenant: Tenant | null }>("/api/me");
      if (result.ok && result.data.tenant) onTenant(result.data.tenant);
      else if (!result.ok) setError(result.error);
      setRefreshKey((k) => k + 1);
      setRefreshedAt(new Date());
    } catch (err) {
      if (err instanceof SignedOutError) onSignedOut();
    } finally {
      setRefreshing(false);
    }
  }

  async function signOut() {
    if (signingOut) return;
    setSigningOut(true);
    await api("/api/auth/logout", { method: "POST" }).catch(() => undefined);
    onSignedOut();
  }

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-10 border-b border-line bg-bg/85 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3 sm:px-6">
          <Logo />
          <span className="hidden h-4 w-px bg-line sm:block" />
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <span className="truncate text-sm text-fg">{tenant.name}</span>
            <Badge tone={tenant.github_installation_id ? "gray" : "amber"}>
              {tenant.github_installation_id ? `installation ${tenant.github_installation_id}` : "no installation"}
            </Badge>
            {auth.type === "oauth" && <span className="text-[11px] text-muted">@{auth.githubLogin}</span>}
            <span className="text-[11px] text-faint">
              {tenant.daily_job_limit} jobs/day · {tenant.max_tokens_per_job.toLocaleString()} tokens/job
            </span>
          </div>
          <div className="ml-auto flex items-center gap-1">
            <span className="hidden pr-2 text-[11px] text-faint sm:inline">
              Last refreshed <time dateTime={refreshedAt.toISOString()}>{refreshedAt.toLocaleTimeString()}</time>
            </span>
            <Button variant="ghost" onClick={refresh} disabled={refreshing}>
              {refreshing ? "Refreshing…" : "Refresh"}
            </Button>
            <Button variant="secondary" onClick={signOut} disabled={signingOut}>
              {signingOut ? "Signing out…" : "Sign out"}
            </Button>
          </div>
        </div>
        {error && (
          <p role="alert" className="mx-auto max-w-6xl px-4 pb-2 text-xs text-danger sm:px-6">{error}</p>
        )}
      </header>

      <main className="mx-auto grid max-w-6xl gap-5 px-4 py-6 sm:px-6 lg:grid-cols-5">
        <div className="flex flex-col gap-5 lg:col-span-2">
          <KeysCard refreshKey={refreshKey} onSignedOut={onSignedOut} />
          <LegacyReposSection refreshKey={refreshKey} onSignedOut={onSignedOut} githubPickers={auth.type === "oauth"} />
        </div>
        <div className="flex flex-col gap-5 lg:col-span-3">
          <ApiSourcesCard refreshKey={refreshKey} onSignedOut={onSignedOut} githubPickers={auth.type === "oauth"} />
          <JobsCard refreshKey={refreshKey} onSignedOut={onSignedOut} />
        </div>
      </main>
    </div>
  );
}
