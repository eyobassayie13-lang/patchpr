"use client";

import type { Repository } from "./api";
import { ReposCard } from "./repos-card";
import { useResource } from "./use-resource";

/**
 * Pre-Phase-2 "spec repo → client repo" pairs, kept so existing workspaces lose nothing. Hidden
 * entirely when the workspace has none (or the list cannot be loaded); collapsed otherwise.
 */
export function LegacyReposSection({ refreshKey, onSignedOut, githubPickers }: {
  refreshKey: number;
  onSignedOut: () => void;
  githubPickers: boolean;
}) {
  const { data } = useResource<{ repositories: Repository[] }>("/api/repositories", refreshKey, onSignedOut);
  const count = data?.repositories.length ?? 0;
  if (count === 0) return null;
  return (
    <details className="group rounded-xl border border-line bg-panel/60">
      <summary className="cursor-pointer list-none px-5 py-3 text-xs text-muted hover:text-fg">
        <span className="mr-1 inline-block transition-transform group-open:rotate-90">›</span>
        Legacy repo pairs <span className="text-faint">({count})</span>
      </summary>
      <div className="px-3 pb-3">
        <ReposCard refreshKey={refreshKey} onSignedOut={onSignedOut} githubPickers={githubPickers} />
      </div>
    </details>
  );
}
