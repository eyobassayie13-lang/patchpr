"use client";

import { useState } from "react";

import { api, type Installation, type Tenant } from "./api";
import { Logo } from "./logo";
import { Button, Card, Empty, ErrorText, Loading } from "./ui";
import { mutate, useResource } from "./use-resource";

/**
 * Shown after GitHub sign-in until the account is connected to a GitHub App installation.
 * Installations come from GitHub via the API (only ones GitHub lists for this user); connecting
 * one creates or reopens that user's workspace.
 */
export function Onboarding({ githubLogin, onLinked, onSignedOut }: {
  githubLogin: string;
  onLinked: (tenant: Tenant) => void;
  onSignedOut: () => void;
}) {
  const { data, error, loading, reload } = useResource<{ installations: Installation[]; installUrl: string | null }>(
    "/api/github/installations",
    0,
    onSignedOut,
  );
  const [linking, setLinking] = useState<string | null>(null);
  const [linkError, setLinkError] = useState("");
  const [signingOut, setSigningOut] = useState(false);

  async function connect(installation: Installation) {
    if (linking) return;
    setLinking(installation.id);
    setLinkError("");
    const result = await mutate<{ tenant: Tenant }>(onSignedOut, "/api/github/link-installation", {
      method: "POST",
      body: { installation_id: installation.id },
    });
    setLinking(null);
    if (result.data?.tenant) onLinked(result.data.tenant);
    else setLinkError(result.error);
  }

  async function signOut() {
    if (signingOut) return;
    setSigningOut(true);
    await api("/api/auth/logout", { method: "POST" }).catch(() => undefined);
    onSignedOut();
  }

  const installations = data?.installations ?? [];
  const installUrl = data?.installUrl ?? null;
  return (
    <main className="mx-auto flex min-h-screen w-full max-w-5xl flex-col px-4 py-8 sm:px-6">
      <div className="flex items-center justify-between">
        <Logo />
        <Button variant="ghost" onClick={signOut} disabled={signingOut}>
          {signingOut ? "Signing out…" : "Sign out"}
        </Button>
      </div>
      <div className="mx-auto w-full max-w-lg py-16">
        <Card
          title={`Welcome, @${githubLogin}`}
          description="Connect the PatchPR GitHub App to an account or organization to create your workspace."
          actions={
            <Button variant="ghost" onClick={reload} disabled={loading}>
              Refresh
            </Button>
          }
        >
          {loading && <Loading label="Loading installations" />}
          <ErrorText>{error}</ErrorText>
          {data && installations.length === 0 && (
            <div className="flex flex-col items-start gap-3">
              <Empty>No PatchPR installation is visible to your GitHub account yet.</Empty>
              {installUrl && (
                <a
                  href={installUrl}
                  className="inline-flex h-8 items-center rounded-md bg-fg px-3 text-xs font-medium text-bg hover:opacity-90"
                >
                  Install PatchPR GitHub App →
                </a>
              )}
              <p className="text-[11px] text-faint">After installing, come back here and press Refresh.</p>
            </div>
          )}
          {installations.length > 0 && (
            <ul className="divide-y divide-line">
              {installations.map((installation) => (
                <li key={installation.id} className="flex items-center gap-3 py-2.5">
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-mono text-xs text-fg">{installation.account_login}</p>
                    <p className="text-[11px] text-faint">
                      {installation.account_type === "Organization" ? "Organization" : "Personal account"} · installation{" "}
                      {installation.id}
                    </p>
                  </div>
                  <Button variant="primary" onClick={() => connect(installation)} disabled={linking !== null}>
                    {linking === installation.id ? "Connecting…" : "Connect workspace"}
                  </Button>
                </li>
              ))}
            </ul>
          )}
          {installations.length > 0 && installUrl && (
            <p className="mt-3 text-[11px] text-faint">
              Missing an organization?{" "}
              <a href={installUrl} className="text-accent hover:underline">
                Install the app there
              </a>
              .
            </p>
          )}
          <div className="mt-2">
            <ErrorText>{linkError}</ErrorText>
          </div>
        </Card>
      </div>
    </main>
  );
}
