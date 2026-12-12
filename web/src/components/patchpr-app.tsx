"use client";

import { useCallback, useEffect, useState } from "react";

import { api, type Tenant } from "./api";
import { Dashboard } from "./dashboard";
import { SignIn } from "./sign-in";

type State = { phase: "loading" } | { phase: "signed-out" } | { phase: "signed-in"; tenant: Tenant };

export function PatchPRApp() {
  const [state, setState] = useState<State>({ phase: "loading" });

  const signedOut = useCallback(() => setState({ phase: "signed-out" }), []);

  useEffect(() => {
    let cancelled = false;
    api<{ tenant: Tenant }>("/api/me")
      .then((result) => {
        if (cancelled) return;
        setState(result.ok ? { phase: "signed-in", tenant: result.data.tenant } : { phase: "signed-out" });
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
    return <SignIn onSignedIn={(tenant) => setState({ phase: "signed-in", tenant })} />;
  }
  return (
    <Dashboard
      tenant={state.tenant}
      onTenant={(tenant) => setState({ phase: "signed-in", tenant })}
      onSignedOut={signedOut}
    />
  );
}

