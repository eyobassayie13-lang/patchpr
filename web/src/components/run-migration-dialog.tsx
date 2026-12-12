"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";

import { Button, ErrorText, Field, Input } from "./ui";
import { mutate } from "./use-resource";

const EMPTY = { repo_slug: "", old_spec_source: "", new_spec_source: "", base_branch: "", test_cmd: "" };

export function RunMigrationDialog({ onClose, onCreated, onSignedOut }: {
  onClose: () => void;
  onCreated: (duplicate: boolean) => void;
  onSignedOut: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [form, setForm] = useState(EMPTY);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    const body: Record<string, string> = {};
    for (const [k, v] of Object.entries(form)) if (v.trim()) body[k] = v.trim();
    const result = await mutate<{ duplicate?: boolean }>(onSignedOut, "/api/jobs", { method: "POST", body });
    setBusy(false);
    if (result.error) setError(result.error);
    else onCreated(Boolean(result.data?.duplicate));
  }

  const set = (field: keyof typeof EMPTY) => (e: { target: { value: string } }) => setForm({ ...form, [field]: e.target.value });

  return (
    <dialog
      ref={ref}
      onClose={onClose}
      className="m-auto w-[calc(100%-2rem)] max-w-lg rounded-xl border border-line bg-panel p-0 text-fg backdrop:bg-black/60"
    >
      <form onSubmit={submit}>
        <header className="border-b border-line px-5 py-4">
          <h2 className="text-sm font-semibold">Run migration</h2>
          <p className="mt-0.5 text-xs text-muted">
            Compare two versions of an OpenAPI spec and migrate a registered, verified repository.
          </p>
        </header>
        <div className="grid gap-3 px-5 py-4">
          <Field label="Repository (registered and verified)">
            <Input required placeholder="owner/client" value={form.repo_slug} onChange={set("repo_slug")} className="font-mono" />
          </Field>
          <Field label="Old spec URL">
            <Input required type="url" placeholder="https://raw.githubusercontent.com/…/openapi.json" value={form.old_spec_source} onChange={set("old_spec_source")} className="font-mono" />
          </Field>
          <Field label="New spec URL">
            <Input required type="url" placeholder="https://raw.githubusercontent.com/…/openapi.json" value={form.new_spec_source} onChange={set("new_spec_source")} className="font-mono" />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Base branch (optional)">
              <Input placeholder="main" value={form.base_branch} onChange={set("base_branch")} className="font-mono" />
            </Field>
            <Field label="Test command (optional)">
              <Input placeholder="pytest -q" value={form.test_cmd} onChange={set("test_cmd")} className="font-mono" />
            </Field>
          </div>
          <p className="text-[11px] text-faint">
            The test command runs in a sandbox with no network and no secrets. Never put credentials in it.
          </p>
          <ErrorText>{error}</ErrorText>
        </div>
        <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">
          <Button type="button" variant="ghost" onClick={() => ref.current?.close()} disabled={busy}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={busy}>{busy ? "Queueing…" : "Queue job"}</Button>
        </footer>
      </form>
    </dialog>
  );
}
