"use client";

import { useEffect, useState, type FormEvent } from "react";

import { api, SignedOutError, type GitHubRepository, type Repository } from "./api";
import { reposPollDelay } from "./polling";
import { Badge, Button, Card, Empty, ErrorText, Field, Input, Loading, repoTone, Select, SuccessText } from "./ui";
import { mutate, useFlash, useResource } from "./use-resource";

const EMPTY_FORM = { full_name: "", target_repo: "", spec_path: "openapi.json", base_branch: "main", test_cmd: "" };
const TEST_CMD_PLACEHOLDER = "pytest -q  or  npm test";

type Picker =
  | { state: "off" } // invite-key sign-in: manual inputs only
  | { state: "loading" }
  | { state: "ready"; repositories: GitHubRepository[] }
  | { state: "unavailable"; message: string }; // e.g. GitHub authorization expired: manual inputs

/**
 * Repositories the PatchPR GitHub App can see for this workspace, for the pickers. Loaded once per
 * refresh; any failure other than a lost session falls back to typing names by hand.
 */
function useGitHubRepositories(enabled: boolean, refreshKey: number, onSignedOut: () => void): Picker {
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

export function ReposCard({ refreshKey, onSignedOut, githubPickers = false }: {
  refreshKey: number;
  onSignedOut: () => void;
  githubPickers?: boolean; // GitHub sign-in: choose repositories from the installation
}) {
  const { data, error, loading, loadedAt, reload } = useResource<{ repositories: Repository[] }>(
    "/api/repositories",
    refreshKey,
    onSignedOut,
    reposPollDelay, // only while the worker still has to verify a repository
  );
  const [success, flash] = useFlash();
  const [deleting, setDeleting] = useState<string | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [formError, setFormError] = useState("");
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<{ id: string; value: string } | null>(null);
  const [savingTest, setSavingTest] = useState<string | null>(null);
  const picker = useGitHubRepositories(githubPickers, refreshKey, onSignedOut);
  const [typeManually, setTypeManually] = useState(false);
  const usePickers = picker.state === "ready" && !typeManually;
  const repoByName = new Map(picker.state === "ready" ? picker.repositories.map((r) => [r.full_name, r]) : []);

  /** Picking a repository fills the base branch with its default branch (the client repo's, if set). */
  function pick(field: "full_name" | "target_repo", value: string) {
    const next = { ...form, [field]: value };
    const branchFrom = repoByName.get(next.target_repo) ?? repoByName.get(next.full_name);
    if (branchFrom) next.base_branch = branchFrom.default_branch;
    setForm(next);
  }

  async function add(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setFormError("");
    const body: Record<string, string> = { full_name: form.full_name.trim() };
    if (form.target_repo.trim()) body.target_repo = form.target_repo.trim();
    if (form.spec_path.trim()) body.spec_path = form.spec_path.trim();
    if (form.base_branch.trim()) body.base_branch = form.base_branch.trim();
    if (form.test_cmd.trim()) body.test_cmd = form.test_cmd.trim();
    const result = await mutate(onSignedOut, "/api/repositories", { method: "POST", body });
    setBusy(false);
    setFormError(result.error);
    if (!result.error) {
      flash(`${body.full_name} added. Verifying access…`);
      setForm(EMPTY_FORM);
      reload();
    }
  }

  async function remove(repo: Repository) {
    if (deleting) return;
    if (!window.confirm(`Stop monitoring ${repo.full_name}?`)) return;
    setDeleting(repo.id);
    const result = await mutate(onSignedOut, `/api/repositories/${encodeURIComponent(repo.id)}`, { method: "DELETE" });
    setDeleting(null);
    setFormError(result.error);
    if (!result.error) {
      flash(`${repo.full_name} removed.`);
      reload();
    }
  }

  /** Saves the repository's test command; null (or blank) clears it so jobs auto-detect again. */
  async function saveTestCmd(repo: Repository, value: string | null) {
    if (savingTest) return;
    setSavingTest(repo.id);
    setFormError("");
    const testCmd = value?.trim() || null;
    const result = await mutate(onSignedOut, `/api/repositories/${encodeURIComponent(repo.id)}`, {
      method: "PATCH",
      body: { test_cmd: testCmd },
    });
    setSavingTest(null);
    setFormError(result.error);
    if (!result.error) {
      setEditing(null);
      flash(testCmd ? `Test command saved for ${repo.full_name}.` : `Test command cleared for ${repo.full_name}.`);
      reload();
    }
  }

  const repos = data?.repositories ?? [];
  const pending = repos.some((r) => r.verification_status === "pending");
  return (
    <Card
      title="Monitored repositories"
      description="Spec repo → client repo. The worker verifies your GitHub App can access both."
      actions={pending ? <Badge tone="amber">verifying…</Badge> : undefined}
      updatedAt={loadedAt}
    >
      {loading && <Loading label="Loading repositories" />}
      <ErrorText>{error}</ErrorText>
      {data && repos.length === 0 && <Empty>No repositories yet.</Empty>}
      <ul className="divide-y divide-line">
        {repos.map((r) => (
          <li key={r.id} className="flex items-start gap-3 py-2.5">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="truncate font-mono text-xs text-fg">{r.full_name}</span>
                {r.target_repo && r.target_repo !== r.full_name && (
                  <>
                    <span className="text-faint">→</span>
                    <span className="truncate font-mono text-xs text-fg">{r.target_repo}</span>
                  </>
                )}
                <Badge tone={repoTone(r.verification_status)} title={r.verification_error ?? undefined}>
                  {r.verification_status}
                </Badge>
              </div>
              <p className="mt-0.5 text-[11px] text-faint">
                {r.spec_path} · {r.base_branch}
              </p>
              {r.verification_status === "rejected" && r.verification_error && (
                <p className="mt-1 text-[11px] text-danger">{r.verification_error}</p>
              )}
              {editing?.id === r.id ? (
                <form
                  className="mt-1.5 flex flex-wrap items-center gap-1.5"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void saveTestCmd(r, editing.value);
                  }}
                >
                  <Input
                    autoFocus
                    aria-label={`Test command for ${r.full_name}`}
                    placeholder={TEST_CMD_PLACEHOLDER}
                    value={editing.value}
                    maxLength={500}
                    onChange={(e) => setEditing({ id: r.id, value: e.target.value })}
                    className="max-w-xs flex-1 font-mono"
                  />
                  <Button type="submit" variant="primary" disabled={savingTest !== null}>
                    {savingTest === r.id ? "Saving…" : "Save"}
                  </Button>
                  <Button type="button" variant="ghost" onClick={() => setEditing(null)} disabled={savingTest !== null}>
                    Cancel
                  </Button>
                </form>
              ) : (
                <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px]">
                  <span className="text-faint">Test</span>
                  {r.test_cmd ? (
                    <code className="rounded bg-raised px-1.5 py-0.5 font-mono text-muted">{r.test_cmd}</code>
                  ) : (
                    <span className="text-faint italic">auto-detect</span>
                  )}
                  <button
                    type="button"
                    className="rounded px-1 text-accent hover:underline disabled:opacity-50"
                    disabled={savingTest !== null}
                    onClick={() => setEditing({ id: r.id, value: r.test_cmd ?? "" })}
                  >
                    {r.test_cmd ? "Edit" : "Set"}
                  </button>
                  {r.test_cmd && (
                    <button
                      type="button"
                      className="rounded px-1 text-muted hover:text-fg hover:underline disabled:opacity-50"
                      disabled={savingTest !== null}
                      onClick={() => void saveTestCmd(r, null)}
                    >
                      {savingTest === r.id ? "Clearing…" : "Clear"}
                    </button>
                  )}
                </div>
              )}
            </div>
            <Button
              variant="danger"
              onClick={() => remove(r)}
              disabled={deleting !== null}
              aria-label={`Remove ${r.full_name}`}
            >
              {deleting === r.id ? "Removing…" : "Remove"}
            </Button>
          </li>
        ))}
      </ul>

      <form onSubmit={add} className="mt-3 grid grid-cols-2 gap-2 border-t border-line pt-4">
        {githubPickers && (
          <div className="col-span-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <span className="text-faint">
              {picker.state === "loading" && "Loading repositories from GitHub…"}
              {picker.state === "ready" && !typeManually && `${picker.repositories.length} repositories from your GitHub installation`}
              {picker.state === "ready" && typeManually && "Typing repository names manually"}
              {picker.state === "unavailable" && `${picker.message} Type repository names instead.`}
            </span>
            {picker.state === "ready" && (
              <button
                type="button"
                className="rounded px-1 text-accent hover:underline"
                onClick={() => setTypeManually((v) => !v)}
              >
                {typeManually ? "Choose from GitHub" : "Type manually"}
              </button>
            )}
          </div>
        )}
        {usePickers ? (
          <>
            <Field label="Spec repository" className="col-span-2 sm:col-span-1">
              <Select required value={form.full_name} onChange={(e) => pick("full_name", e.target.value)} className="font-mono">
                <option value="">Choose a repository…</option>
                {picker.repositories.map((r) => (
                  <option key={r.full_name} value={r.full_name}>
                    {r.full_name}
                    {r.private ? " (private)" : ""}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Target client repository" className="col-span-2 sm:col-span-1">
              <Select value={form.target_repo} onChange={(e) => pick("target_repo", e.target.value)} className="font-mono">
                <option value="">Same as spec repository</option>
                {picker.repositories.map((r) => (
                  <option key={r.full_name} value={r.full_name}>
                    {r.full_name}
                    {r.private ? " (private)" : ""}
                  </option>
                ))}
              </Select>
            </Field>
          </>
        ) : (
          <>
            <Field label="Spec repository" className="col-span-2 sm:col-span-1">
              <Input
                required
                placeholder="owner/api"
                value={form.full_name}
                onChange={(e) => setForm({ ...form, full_name: e.target.value })}
                className="font-mono"
              />
            </Field>
            <Field label="Client repository (optional)" className="col-span-2 sm:col-span-1">
              <Input
                placeholder="owner/client"
                value={form.target_repo}
                onChange={(e) => setForm({ ...form, target_repo: e.target.value })}
                className="font-mono"
              />
            </Field>
          </>
        )}
        <Field label="Spec path">
          <Input value={form.spec_path} onChange={(e) => setForm({ ...form, spec_path: e.target.value })} className="font-mono" />
        </Field>
        <Field label="Base branch">
          <Input value={form.base_branch} onChange={(e) => setForm({ ...form, base_branch: e.target.value })} className="font-mono" />
        </Field>
        <Field label="Test command (optional)" className="col-span-2">
          <Input
            placeholder={TEST_CMD_PLACEHOLDER}
            value={form.test_cmd}
            maxLength={500}
            onChange={(e) => setForm({ ...form, test_cmd: e.target.value })}
            className="font-mono"
          />
        </Field>
        <div className="col-span-2 flex items-center justify-between gap-2">
          <div>
            <ErrorText>{formError}</ErrorText>
            <SuccessText>{success}</SuccessText>
          </div>
          <Button type="submit" variant="primary" disabled={busy || !form.full_name.trim()} className="ml-auto">
            {busy ? "Adding…" : "Add repository"}
          </Button>
        </div>
      </form>
    </Card>
  );
}
