"use client";

import { useCallback, useEffect, useState } from "react";

import { api, type AuthInfo, type Tenant } from "./api";
import { Dashboard } from "./dashboard";
import { Onboarding } from "./onboarding";
import { SignIn } from "./sign-in";

type State =
  | { phase: "loading" }
  | { phase: "signed-out" }
  | { phase: "onboarding"; githubLogin: string } // GitHub sign-in without a linked installation
  | { phase: "signed-in"; tenant: Tenant; auth: AuthInfo };

type Me = { tenant: Tenant | null; auth: AuthInfo };

function stateFor(me: Me): State {
  if (me.tenant) return { phase: "signed-in", tenant: me.tenant, auth: me.auth };
  return me.auth.type === "oauth" ? { phase: "onboarding", githubLogin: me.auth.githubLogin } : { phase: "signed-out" };
}

export function PatchPRApp() {
  const [state, setState] = useState<State>({ phase: "loading" });

  const signedOut = useCallback(() => setState({ phase: "signed-out" }), []);

  useEffect(() => {
    let cancelled = false;
    api<Me>("/api/me")
      .then((result) => {
        if (cancelled) return;
        setState(result.ok ? stateFor(result.data) : { phase: "signed-out" });
      })
      .catch(() => {
        if (!cancelled) setState({ phase: "signed-out" });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (state.phase === "loading") {
    return <div className="grid min-h-screen place-items-center text-xs text-faint">Loading…</div>;
  }
  if (state.phase === "signed-out") {
    return <SignIn onSignedIn={(tenant) => setState({ phase: "signed-in", tenant, auth: { type: "tenant_key" } })} />;
  }
  if (state.phase === "onboarding") {
    const auth: AuthInfo = { type: "oauth", githubLogin: state.githubLogin };
    return (
      <Onboarding
        githubLogin={state.githubLogin}
        onLinked={(tenant) => setState({ phase: "signed-in", tenant, auth })}
        onSignedOut={signedOut}
      />
    );
  }
  return (
    <Dashboard
      tenant={state.tenant}
      auth={state.auth}
      onTenant={(tenant) => setState({ phase: "signed-in", tenant, auth: state.auth })}
      onSignedOut={signedOut}
    />
  );
}
