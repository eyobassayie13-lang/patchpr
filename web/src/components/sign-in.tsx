"use client";

import { useEffect, useState, type FormEvent } from "react";

import { api, SignedOutError, type Tenant } from "./api";
import { Logo } from "./logo";
import { Button, ErrorText, Input } from "./ui";

const STEPS = [
  { title: "Install the GitHub App", body: "Grant PatchPR access to your API and client repositories." },
  { title: "Add your AI key", body: "Bring your own Groq, Gemini, OpenAI, Anthropic or OpenRouter key. Stored encrypted." },
  { title: "Push an OpenAPI change", body: "PatchPR migrates your client and opens a verified pull request." },
];

// Fixed messages for /?auth_error=<reason> (set by the GitHub sign-in callback). Unknown reasons
// get the generic text: the query string is never rendered.
const AUTH_ERRORS: Record<string, string> = {
  access_denied: "GitHub sign-in was cancelled.",
  state_mismatch: "That sign-in link expired or was opened in another browser. Please try again.",
  installation_already_linked: "That GitHub installation is already connected to another PatchPR workspace.",
  installation_not_accessible: "GitHub does not list that installation for your account.",
  rate_limited: "Too many sign-in attempts. Please wait a few minutes and try again.",
  github_disabled: "GitHub sign-in is not available. Use your workspace key.",
  github_oauth_not_configured: "GitHub sign-in is not available. Use your workspace key.",
  invalid_redirect_uri: "GitHub sign-in is not allowed from this address.",
  unavailable: "PatchPR could not be reached. Please try again shortly.",
};
const GENERIC_AUTH_ERROR = "GitHub sign-in did not complete. Please try again.";

interface AuthConfig {
  githubOAuthEnabled: boolean;
  installUrl: string | null;
}

export function SignIn({ onSignedIn }: { onSignedIn: (tenant: Tenant) => void }) {
  const [key, setKey] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [config, setConfig] = useState<AuthConfig | null>(null);
  // SignIn renders only in the browser (after /api/me), so the URL can be read during the first render.
  const [authError] = useState(() => {
    if (typeof window === "undefined") return "";
    const reason = new URLSearchParams(window.location.search).get("auth_error");
    return reason ? (AUTH_ERRORS[reason] ?? GENERIC_AUTH_ERROR) : "";
  });

  useEffect(() => {
    // Drop ?auth_error= from the address bar so a reload does not show the message again.
    if (new URLSearchParams(window.location.search).has("auth_error")) {
      window.history.replaceState(null, "", window.location.pathname);
    }
    let cancelled = false;
    api<AuthConfig>("/api/auth/config")
      .then((result) => {
        if (!cancelled) setConfig(result.ok ? result.data : { githubOAuthEnabled: false, installUrl: null });
      })
      .catch(() => {
        if (!cancelled) setConfig({ githubOAuthEnabled: false, installUrl: null });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const github = config?.githubOAuthEnabled === true;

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

  // A JSX value, not a nested component: a nested component would remount the input on each keystroke.
  const keyForm = (
    <form onSubmit={submit} className="mt-3">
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
  );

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

        <div className="mt-10 w-full max-w-sm rounded-xl border border-line bg-panel p-5">
          {authError && (
            <p role="alert" className="mb-4 rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger">
              {authError}
            </p>
          )}
          {config === null ? (
            <p className="py-6 text-center text-xs text-faint">Loading…</p>
          ) : github ? (
            <>
              {/* A full navigation, not fetch(): the BFF sets the state cookie and redirects to GitHub. */}
              <a
                href="/api/auth/github/start"
                className="flex h-9 w-full items-center justify-center gap-2 rounded-md bg-fg text-sm font-medium text-bg hover:opacity-90"
              >
                <GitHubMark />
                Continue with GitHub
              </a>
              <p className="mt-2 text-center text-[11px] text-faint">Sign in, then connect the PatchPR GitHub App.</p>
              <details className="group mt-5 border-t border-line pt-4">
                <summary className="cursor-pointer list-none text-xs text-muted hover:text-fg">
                  <span className="mr-1 inline-block transition-transform group-open:rotate-90">›</span>
                  Sign in with invite key (<span className="font-mono">ppr_tnt_…</span>)
                </summary>
                {keyForm}
              </details>
            </>
          ) : (
            keyForm
          )}
        </div>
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

function GitHubMark() {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" className="size-4 fill-current">
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" />
    </svg>
  );
}
