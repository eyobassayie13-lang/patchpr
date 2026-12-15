"use client";

import { useEffect, useState } from "react";

import { api, SignedOutError, type GitHubRepository } from "./api";

export type Picker =
  | { state: "off" } // invite-key sign-in: manual inputs only
  | { state: "loading" }
  | { state: "ready"; repositories: GitHubRepository[] }
  | { state: "unavailable"; message: string }; // e.g. GitHub authorization expired: manual inputs

/**
 * Repositories the PatchPR GitHub App can see for this workspace, for the pickers. Loaded once per
 * refresh; any failure other than a lost session falls back to typing names by hand.
 */
export function useGitHubRepositories(enabled: boolean, refreshKey: number, onSignedOut: () => void): Picker {
  const [picker, setPicker] = useState<Picker>(enabled ? { state: "loading" } : { state: "off" });
  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    api<{ repositories: GitHubRepository[] }>("/api/github/repositories")
      .then((result) => {
        if (cancelled) return;
        if (result.ok) setPicker({ state: "ready", repositories: result.data.repositories });
        else setPicker({ state: "unavailable", message: result.error });
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof SignedOutError) onSignedOut();
        else setPicker({ state: "unavailable", message: "Could not load repositories from GitHub." });
      });
    return () => {
      cancelled = true;
    };
  }, [enabled, refreshKey, onSignedOut]);
  return picker;
}
