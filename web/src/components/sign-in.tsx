"use client";

import { useState, type FormEvent } from "react";

import { api, SignedOutError, type Tenant } from "./api";
import { Logo } from "./logo";
import { Button, ErrorText, Input } from "./ui";

const STEPS = [
  { title: "Install the GitHub App", body: "Grant PatchPR access to your API and client repositories." },
  { title: "Add your AI key", body: "Bring your own Groq or Gemini key. Stored encrypted, never shown again." },
  { title: "Push an OpenAPI change", body: "PatchPR migrates your client and opens a verified pull request." },
];

export function SignIn({ onSignedIn }: { onSignedIn: (tenant: Tenant) => void }) {
  const [key, setKey] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    const apiKey = key;
    setKey("");
    try {
      const result = await api<{ tenant: Tenant }>("/api/auth/login", { method: "POST", body: { apiKey } });
      if (result.ok) onSignedIn(result.data.tenant);
      else setError(result.error);
    } catch (err) {
      setError(err instanceof SignedOutError ? "This key was not accepted. Check it and try again." : "Sign-in failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="mx-auto flex min-h-screen w-full max-w-5xl flex-col px-4 py-8 sm:px-6">
      <Logo />
      <div className="flex flex-1 flex-col items-center justify-center py-16">
        <p className="mb-3 rounded-full border border-line px-2.5 py-0.5 text-[11px] text-muted">Invite-only beta</p>
        <h1 className="max-w-xl text-center text-3xl font-semibold tracking-tight text-fg sm:text-4xl">
          Ship API changes without breaking your clients.
        </h1>
        <p className="mt-3 max-w-lg text-center text-sm text-muted">
          Automated OpenAPI breaking-change migrations, verified in isolated sandboxes.
        </p>

        <form onSubmit={submit} className="mt-10 w-full max-w-sm rounded-xl border border-line bg-panel p-5">
          <label htmlFor="tenant-key" className="text-xs font-medium text-fg">
            Workspace key
          </label>
          <p className="mt-0.5 text-[11px] text-faint">The ppr_tnt_… key you received with your invite.</p>
          <Input
            id="tenant-key"
            type="password"
            autoComplete="off"
            spellCheck={false}
            placeholder="ppr_tnt_••••••••"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            className="mt-3 h-9 font-mono"
            aria-invalid={Boolean(error)}
          />
          <div className="mt-2 min-h-4">
            <ErrorText>{error}</ErrorText>
          </div>
          <Button type="submit" variant="primary" disabled={busy || !key.trim()} className="mt-2 h-9 w-full">
            {busy ? "Signing in…" : "Sign in"}
          </Button>
        </form>
      </div>

      <ol className="grid gap-3 border-t border-line pt-6 sm:grid-cols-3">
        {STEPS.map((step, i) => (
          <li key={step.title} className="flex gap-3">
            <span className="grid size-5 shrink-0 place-items-center rounded-full border border-line text-[10px] text-muted">
              {i + 1}
            </span>
            <div>
              <p className="text-xs font-medium text-fg">{step.title}</p>
              <p className="mt-0.5 text-[11px] text-faint">{step.body}</p>
            </div>
          </li>
        ))}
      </ol>
    </main>
  );
}
