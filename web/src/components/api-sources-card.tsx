"use client";

import { useEffect, useState, type FormEvent, type ReactNode } from "react";

import { formatTime, type ApiSource, type ApiSourceTarget, type GitHubRepository } from "./api";
import { POLL_NOW_WATCH_MS, apiSourcesPollDelay, type PollWatch } from "./polling";
import { Badge, Button, Card, Empty, ErrorText, Field, Input, Loading, Select, SuccessText, cx, repoTone } from "./ui";
import { mutate, useFlash, useResource } from "./use-resource";
import { useGitHubRepositories, type Picker } from "./use-github-repositories";

const TEST_CMD_PLACEHOLDER = "pytest -q  or  npm test";
const POLL_INTERVALS = [
  { minutes: 15, label: "15 min" },
  { minutes: 60, label: "60 min" },
  { minutes: 360, label: "6 hours" },
  { minutes: 1440, label: "24 hours" },
] as const;

type SourceType = ApiSource["source_type"];

function intervalLabel(minutes: number): string {
  const preset = POLL_INTERVALS.find((p) => p.minutes === minutes);
  if (preset) return preset.label;
  return minutes % 60 === 0 ? `${minutes / 60} hours` : `${minutes} min`;
}

function sourcePath(source: ApiSource, suffix = ""): string {
  return `/api/api-sources/${encodeURIComponent(source.id)}${suffix}`;
}

function StatusBadge({ status, error }: { status: string; error: string | null }) {
  return (
    <Badge tone={repoTone(status)} title={error ?? undefined}>
      {status}
    </Badge>
  );
}

function LinkButton({ children, tone = "accent", ...props }: {
  children: ReactNode;
  tone?: "accent" | "muted";
  onClick: () => void;
  disabled?: boolean;
  "aria-label"?: string;
}) {
  return (
    <button
      type="button"
      {...props}
      className={cx(
        "rounded px-1 hover:underline disabled:opacity-50",
        tone === "accent" ? "text-accent" : "text-muted hover:text-fg",
      )}
    >
      {children}
    </button>
  );
}

/** Repository select from the GitHub installation, or a text input (invite-key sign-in or fallback). */
function RepoInput({ picker, manual, value, onChange, label, placeholder, className }: {
  picker: Picker;
  manual: boolean;
  value: string;
  onChange: (fullName: string, repo?: GitHubRepository) => void;
  label: string;
  placeholder: string;
  className?: string;
}) {
  if (picker.state === "ready" && !manual) {
    return (
      <Field label={label} className={className}>
        <Select
          required
          value={value}
          onChange={(e) => onChange(e.target.value, picker.repositories.find((r) => r.full_name === e.target.value))}
          className="font-mono"
        >
          <option value="">Choose a repository…</option>
          {picker.repositories.map((r) => (
            <option key={r.full_name} value={r.full_name}>
              {r.full_name}
              {r.private ? " (private)" : ""}
            </option>
          ))}
        </Select>
      </Field>
    );
  }
  return (
    <Field label={label} className={className}>
      <Input required placeholder={placeholder} value={value} onChange={(e) => onChange(e.target.value)} className="font-mono" />
    </Field>
  );
}

/** "N repositories from GitHub · Type manually" line; hidden for invite-key sign-ins. */
function PickerNote({ picker, manual, onToggle }: { picker: Picker; manual: boolean; onToggle: () => void }) {
  if (picker.state === "off") return null;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
      <span className="text-faint">
        {picker.state === "loading" && "Loading repositories from GitHub…"}
        {picker.state === "ready" && !manual && `${picker.repositories.length} repositories from your GitHub installation`}
        {picker.state === "ready" && manual && "Typing repository names manually"}
        {picker.state === "unavailable" && `${picker.message} Type repository names instead.`}
      </span>
      {picker.state === "ready" && (
        <LinkButton onClick={onToggle}>{manual ? "Choose from GitHub" : "Type manually"}</LinkButton>
      )}
    </div>
  );
}

// --- Add API source ----------------------------------------------------------------------------

// Public OpenAPI specs verified 2026-12-16 through PatchPR's own poller fetch (HTTPS 200, valid
// OpenAPI, under the 5 MiB snapshot cap). Stripe, GitHub REST and Cloudflare are omitted: their
// published specs exceed that cap, so every poll would fail.
const PRESET_APIS = [
  { name: "OpenAI API", spec_url: "https://raw.githubusercontent.com/openai/openai-openapi/master/openapi.yaml" },
  { name: "Discord HTTP API", spec_url: "https://raw.githubusercontent.com/discord/discord-api-spec/main/specs/openapi.json" },
  { name: "Twilio Messaging v1", spec_url: "https://raw.githubusercontent.com/twilio/twilio-oai/main/spec/json/twilio_messaging_v1.json" },
  { name: "Swagger Petstore (demo)", spec_url: "https://petstore3.swagger.io/api/v3/openapi.json" },
] as const;

const EMPTY_SOURCE = { name: "", repo: "", spec_path: "openapi.json", base_branch: "", spec_url: "", interval: 60 };

function AddSourceForm({ picker, onSignedOut, onCreated }: {
  picker: Picker;
  onSignedOut: () => void;
  onCreated: (message: string) => void;
}) {
  const [type, setType] = useState<SourceType>("github_repo");
  const [form, setForm] = useState(EMPTY_SOURCE);
  const [manual, setManual] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const ready = type === "github_repo" ? form.repo.trim() !== "" : form.spec_url.trim() !== "";

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !ready) return;
    setBusy(true);
    setError("");
    const body: Record<string, unknown> = { source_type: type };
    if (form.name.trim()) body.name = form.name.trim();
    if (type === "github_repo") {
      body.repo_full_name = form.repo.trim();
      body.spec_path = form.spec_path.trim() || "openapi.json";
      if (form.base_branch.trim()) body.base_branch = form.base_branch.trim();
    } else {
      body.spec_url = form.spec_url.trim();
      body.poll_interval_minutes = form.interval;
    }
    const result = await mutate<{ source: ApiSource }>(onSignedOut, "/api/api-sources", { method: "POST", body });
    setBusy(false);
    if (result.error) {
      setError(result.error);
      return;
    }
    const name = result.data?.source.name ?? "API source";
    setForm(EMPTY_SOURCE);
    onCreated(
      type === "github_repo"
        ? `${name} added. Verifying access…`
        : `${name} added. Subscribe a client repo to start polling.`,
    );
  }

  return (
    <form onSubmit={submit} className="grid grid-cols-2 gap-2 border-t border-line pt-4">
      <div className="col-span-2 flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-medium text-fg">Add API source</span>
        <div role="group" aria-label="Source type" className="inline-flex rounded-md border border-line bg-bg p-0.5">
          {(
            [
              ["github_repo", "GitHub repository"],
              ["hosted_url", "Hosted OpenAPI URL"],
            ] as const
          ).map(([value, label]) => (
            <button
              key={value}
              type="button"
              aria-pressed={type === value}
              onClick={() => {
                setType(value);
                setError("");
              }}
              className={cx(
                "h-7 rounded px-2.5 text-[11px] font-medium transition-colors",
                type === value ? "bg-raised text-fg" : "text-muted hover:text-fg",
              )}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {type === "github_repo" ? (
        <>
          <div className="col-span-2">
            <PickerNote picker={picker} manual={manual} onToggle={() => setManual((v) => !v)} />
          </div>
          <RepoInput
            picker={picker}
            manual={manual}
            label="Spec repository"
            placeholder="owner/api"
            className="col-span-2 sm:col-span-1"
            value={form.repo}
            onChange={(repo, meta) =>
              setForm({ ...form, repo, base_branch: meta ? meta.default_branch : form.base_branch })
            }
          />
          <Field label="Name (optional)" className="col-span-2 sm:col-span-1">
            <Input
              placeholder={form.repo.includes("/") ? form.repo.split("/").pop() : "Public API"}
              maxLength={200}
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </Field>
          <Field label="Spec path">
            <Input value={form.spec_path} onChange={(e) => setForm({ ...form, spec_path: e.target.value })} className="font-mono" />
          </Field>
          <Field label="Base branch">
            <Input
              placeholder="main"
              value={form.base_branch}
              onChange={(e) => setForm({ ...form, base_branch: e.target.value })}
              className="font-mono"
            />
          </Field>
        </>
      ) : (
        <>
          <Field label="Preset API (optional)" className="col-span-2">
            <Select
              value={PRESET_APIS.find((p) => p.spec_url === form.spec_url.trim())?.spec_url ?? ""}
              onChange={(e) => {
                const preset = PRESET_APIS.find((p) => p.spec_url === e.target.value);
                if (preset) setForm({ ...form, name: preset.name, spec_url: preset.spec_url });
              }}
            >
              <option value="">Custom URL</option>
              {PRESET_APIS.map((p) => (
                <option key={p.spec_url} value={p.spec_url}>
                  {p.name}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Name" className="col-span-2 sm:col-span-1">
            <Input
              placeholder="Payments API"
              maxLength={200}
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </Field>
          <Field label="Poll interval" className="col-span-2 sm:col-span-1">
            <Select value={form.interval} onChange={(e) => setForm({ ...form, interval: Number(e.target.value) })}>
              {POLL_INTERVALS.map((p) => (
                <option key={p.minutes} value={p.minutes}>
                  Every {p.label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Spec URL (HTTPS)" className="col-span-2">
            <Input
              required
              type="url"
              inputMode="url"
              placeholder="https://api.example.com/openapi.json"
              maxLength={2048}
              value={form.spec_url}
              onChange={(e) => setForm({ ...form, spec_url: e.target.value })}
              className="font-mono"
            />
          </Field>
        </>
      )}

      <div className="col-span-2 flex items-center justify-between gap-2">
        <ErrorText>{error}</ErrorText>
        <Button type="submit" variant="primary" disabled={busy || !ready} className="ml-auto">
          {busy ? "Adding…" : "Add API source"}
        </Button>
      </div>
    </form>
  );
}

// --- Subscribed client repositories ------------------------------------------------------------

function TargetRow({ source, target, onSignedOut, onDone }: {
  source: ApiSource;
  target: ApiSourceTarget;
  onSignedOut: () => void;
  onDone: (message: string) => void;
}) {
  const [editing, setEditing] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [error, setError] = useState("");
  const path = sourcePath(source, `/targets/${encodeURIComponent(target.id)}`);
  const locked = saving || removing;

  async function saveTestCmd(value: string | null) {
    if (locked) return;
    setSaving(true);
    setError("");
    const testCmd = value?.trim() || null;
    const result = await mutate(onSignedOut, path, { method: "PATCH", body: { test_cmd: testCmd } });
    setSaving(false);
    if (result.error) {
      setError(result.error);
      return;
    }
    setEditing(null);
    onDone(testCmd ? `Test command saved for ${target.target_repo}.` : `Test command cleared for ${target.target_repo}.`);
  }

  async function remove() {
    if (locked) return;
    if (!window.confirm(`Unsubscribe ${target.target_repo} from ${source.name}? It will no longer receive migration PRs for this API.`)) return;
    setRemoving(true);
    setError("");
    const result = await mutate(onSignedOut, path, { method: "DELETE" });
    setRemoving(false);
    if (result.error) setError(result.error);
    else onDone(`${target.target_repo} unsubscribed from ${source.name}.`);
  }

  return (
    <li className="flex items-start gap-2 py-2">
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="truncate font-mono text-xs text-fg">{target.target_repo}</span>
          <span className="text-[11px] text-faint">{target.base_branch}</span>
          <StatusBadge status={target.verification_status} error={target.verification_error} />
        </div>
        {target.verification_status === "rejected" && target.verification_error && (
          <p className="mt-1 text-[11px] text-danger">{target.verification_error}</p>
        )}
        {editing !== null ? (
          <form
            className="mt-1.5 flex flex-wrap items-center gap-1.5"
            onSubmit={(e) => {
              e.preventDefault();
              void saveTestCmd(editing);
            }}
          >
            <Input
              autoFocus
              aria-label={`Test command for ${target.target_repo}`}
              placeholder={TEST_CMD_PLACEHOLDER}
              value={editing}
              maxLength={500}
              onChange={(e) => setEditing(e.target.value)}
              className="max-w-xs flex-1 font-mono"
            />
            <Button type="submit" variant="primary" disabled={locked}>
              {saving ? "Saving…" : "Save"}
            </Button>
            <Button type="button" variant="ghost" onClick={() => setEditing(null)} disabled={locked}>
              Cancel
            </Button>
          </form>
        ) : (
          <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="text-faint">Test</span>
            {target.test_cmd ? (
              <code className="rounded bg-raised px-1.5 py-0.5 font-mono text-muted">{target.test_cmd}</code>
            ) : (
              <span className="text-faint italic">auto-detect</span>
            )}
            <LinkButton disabled={locked} onClick={() => setEditing(target.test_cmd ?? "")}>
              {target.test_cmd ? "Edit" : "Set"}
            </LinkButton>
            {target.test_cmd && (
              <LinkButton tone="muted" disabled={locked} onClick={() => void saveTestCmd(null)}>
                {saving ? "Clearing…" : "Clear"}
              </LinkButton>
            )}
          </div>
        )}
        <ErrorText>{error}</ErrorText>
      </div>
      <Button variant="danger" onClick={remove} disabled={locked} aria-label={`Remove ${target.target_repo} from ${source.name}`}>
        {removing ? "Removing…" : "Remove"}
      </Button>
    </li>
  );
}

const EMPTY_TARGET = { target_repo: "", base_branch: "main", test_cmd: "" };

function AddTargetForm({ source, picker, onSignedOut, onDone }: {
  source: ApiSource;
  picker: Picker;
  onSignedOut: () => void;
  onDone: (message: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState(EMPTY_TARGET);
  const [manual, setManual] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  if (!open) {
    return (
      <button type="button" onClick={() => setOpen(true)} className="mt-1 text-[11px] font-medium text-accent hover:underline">
        + Add client repo
      </button>
    );
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !form.target_repo.trim()) return;
    setBusy(true);
    setError("");
    const body: Record<string, string> = { target_repo: form.target_repo.trim() };
    if (form.base_branch.trim()) body.base_branch = form.base_branch.trim();
    if (form.test_cmd.trim()) body.test_cmd = form.test_cmd.trim();
    const result = await mutate(onSignedOut, sourcePath(source, "/targets"), { method: "POST", body });
    setBusy(false);
    if (result.error) {
      setError(result.error);
      return;
    }
    setForm(EMPTY_TARGET);
    setOpen(false);
    onDone(`${body.target_repo} subscribed to ${source.name}. Verifying access…`);
  }

  return (
    <form onSubmit={submit} className="mt-2 grid grid-cols-2 gap-2 rounded-lg border border-line bg-bg/40 p-3">
      <div className="col-span-2">
        <PickerNote picker={picker} manual={manual} onToggle={() => setManual((v) => !v)} />
      </div>
      <RepoInput
        picker={picker}
        manual={manual}
        label="Client repository"
        placeholder="owner/client"
        className="col-span-2 sm:col-span-1"
        value={form.target_repo}
        onChange={(repo, meta) => setForm({ ...form, target_repo: repo, base_branch: meta ? meta.default_branch : form.base_branch })}
      />
      <Field label="Base branch" className="col-span-2 sm:col-span-1">
        <Input value={form.base_branch} onChange={(e) => setForm({ ...form, base_branch: e.target.value })} className="font-mono" />
      </Field>
      <Field label="Test command (optional)" className="col-span-2">
        <Input
          placeholder={TEST_CMD_PLACEHOLDER}
          maxLength={500}
          value={form.test_cmd}
          onChange={(e) => setForm({ ...form, test_cmd: e.target.value })}
          className="font-mono"
        />
      </Field>
      <div className="col-span-2 flex items-center justify-end gap-2">
        <div className="mr-auto">
          <ErrorText>{error}</ErrorText>
        </div>
        <Button
          type="button"
          variant="ghost"
          disabled={busy}
          onClick={() => {
            setOpen(false);
            setError("");
          }}
        >
          Cancel
        </Button>
        <Button type="submit" variant="primary" disabled={busy || !form.target_repo.trim()}>
          {busy ? "Adding…" : "Add client repo"}
        </Button>
      </div>
    </form>
  );
}

// --- One API source ----------------------------------------------------------------------------

function SourceItem({ source, picker, waitingForPoll, onSignedOut, onDone, onPollRequested }: {
  source: ApiSource;
  picker: Picker;
  waitingForPoll: boolean;
  onSignedOut: () => void;
  onDone: (message: string) => void;
  onPollRequested: (source: ApiSource) => void;
}) {
  const [deleting, setDeleting] = useState(false);
  const [polling, setPolling] = useState(false);
  const [error, setError] = useState("");
  const hosted = source.source_type === "hosted_url";
  const hasVerifiedTarget = source.targets.some((t) => t.verification_status === "verified");

  async function remove() {
    if (deleting) return;
    const count = source.targets.length;
    const warning = count
      ? ` This also removes its ${count} subscribed client repo${count === 1 ? "" : "s"}.`
      : "";
    if (!window.confirm(`Delete the API source ${source.name}?${warning}`)) return;
    setDeleting(true);
    setError("");
    const result = await mutate(onSignedOut, sourcePath(source), { method: "DELETE" });
    setDeleting(false);
    if (result.error) setError(result.error);
    else onDone(`${source.name} deleted.`);
  }

  async function pollNow() {
    if (polling) return;
    setPolling(true);
    setError("");
    const result = await mutate(onSignedOut, sourcePath(source, "/poll"), { method: "POST" });
    setPolling(false);
    if (result.error) setError(result.error);
    else onPollRequested(source);
  }

  return (
    <li className="rounded-lg border border-line bg-bg/30 p-3">
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="truncate text-sm font-medium text-fg">{source.name}</span>
            <Badge tone={hosted ? "blue" : "gray"}>{hosted ? "Hosted URL" : "GitHub repo"}</Badge>
            <StatusBadge status={source.verification_status} error={source.verification_error} />
          </div>
          {hosted ? (
            <p className="mt-0.5 break-all font-mono text-[11px] text-muted">
              {source.spec_url}
              <span className="font-sans text-faint"> · every {intervalLabel(source.poll_interval_minutes)}</span>
            </p>
          ) : (
            <p className="mt-0.5 truncate font-mono text-[11px] text-muted">
              {source.repo_full_name}
              <span className="text-faint">
                {" "}
                · {source.spec_path}
                {source.base_branch ? ` · ${source.base_branch}` : ""}
              </span>
            </p>
          )}
          {source.verification_status === "rejected" && source.verification_error && (
            <p className="mt-1 text-[11px] text-danger">{source.verification_error}</p>
          )}
        </div>
        <Button variant="danger" onClick={remove} disabled={deleting} aria-label={`Delete ${source.name}`}>
          {deleting ? "Deleting…" : "Delete"}
        </Button>
      </div>

      {hosted && (
        <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px]">
          <span className="text-faint">
            {source.last_polled_at ? `Last polled ${formatTime(source.last_polled_at)}` : "Not polled yet"}
          </span>
          {source.last_spec_sha256 && (
            <Badge title={`Spec SHA-256 ${source.last_spec_sha256}`}>
              <span className="font-mono">{source.last_spec_sha256.slice(0, 8)}</span>
            </Badge>
          )}
          {waitingForPoll && <Badge tone="amber">waiting for worker…</Badge>}
          <Button variant="secondary" className="ml-auto h-7" onClick={pollNow} disabled={polling || waitingForPoll}>
            {polling ? "Requesting…" : "Poll now"}
          </Button>
        </div>
      )}
      {hosted && source.last_poll_error && (
        <p role="alert" className="mt-2 rounded-md border border-danger/30 bg-danger/10 px-2.5 py-1.5 text-[11px] text-danger">
          Last poll failed: {source.last_poll_error}
        </p>
      )}
      {hosted && !hasVerifiedTarget && (
        <p className="mt-1 text-[11px] text-faint">Polling starts once a subscribed client repo is verified.</p>
      )}
      <ErrorText>{error}</ErrorText>

      <div className="mt-3 border-t border-line pt-2">
        <p className="text-[11px] font-medium text-muted">
          Client repos <span className="text-faint">({source.targets.length})</span>
        </p>
        {source.targets.length === 0 ? (
          <p className="py-1.5 text-[11px] text-faint">No client repos subscribed yet.</p>
        ) : (
          <ul className="divide-y divide-line">
            {source.targets.map((t) => (
              <TargetRow key={t.id} source={source} target={t} onSignedOut={onSignedOut} onDone={onDone} />
            ))}
          </ul>
        )}
        <AddTargetForm source={source} picker={picker} onSignedOut={onSignedOut} onDone={onDone} />
      </div>
    </li>
  );
}

// --- The card ----------------------------------------------------------------------------------

export function ApiSourcesCard({ refreshKey, onSignedOut, githubPickers = false }: {
  refreshKey: number;
  onSignedOut: () => void;
  githubPickers?: boolean; // GitHub sign-in: choose repositories from the installation
}) {
  const [watch, setWatch] = useState<PollWatch | null>(null);
  const { data, error, loading, loadedAt, reload } = useResource<{ sources: ApiSource[] }>(
    "/api/api-sources",
    refreshKey,
    onSignedOut,
    (current) => apiSourcesPollDelay(current, watch), // only while something is pending or a poll is awaited
  );
  const picker = useGitHubRepositories(githubPickers, refreshKey, onSignedOut);
  const [success, flash] = useFlash();

  // A watched "Poll now" ends at its deadline even if the worker never polled.
  useEffect(() => {
    if (!watch) return;
    const timer = setTimeout(() => setWatch(null), Math.max(0, watch.until - Date.now()));
    return () => clearTimeout(timer);
  }, [watch]);

  function done(message: string) {
    flash(message);
    reload();
  }

  function pollRequested(source: ApiSource) {
    setWatch({ sourceId: source.id, lastPolledAt: source.last_polled_at, until: Date.now() + POLL_NOW_WATCH_MS });
    flash(`Poll requested for ${source.name}. The worker checks within a minute.`);
    reload();
  }

  const sources = data?.sources ?? [];
  const pending = sources.some(
    (s) => s.verification_status === "pending" || s.targets.some((t) => t.verification_status === "pending"),
  );
  return (
    <Card
      title="API Sources & Client Repos"
      description="Each API spec (GitHub repo or hosted URL) feeds every client repo subscribed to it."
      actions={pending ? <Badge tone="amber">verifying…</Badge> : undefined}
      updatedAt={loadedAt}
    >
      {loading && <Loading label="Loading API sources" />}
      <ErrorText>{error}</ErrorText>
      {data && sources.length === 0 && <Empty>No API sources yet. Add a spec repository or a hosted OpenAPI URL below.</Empty>}
      {sources.length > 0 && (
        <ul className="mb-4 flex flex-col gap-3">
          {sources.map((s) => (
            <SourceItem
              key={s.id}
              source={s}
              picker={picker}
              waitingForPoll={watch?.sourceId === s.id && s.last_polled_at === watch.lastPolledAt}
              onSignedOut={onSignedOut}
              onDone={done}
              onPollRequested={pollRequested}
            />
          ))}
        </ul>
      )}
      <SuccessText>{success}</SuccessText>
      <AddSourceForm picker={picker} onSignedOut={onSignedOut} onCreated={done} />
    </Card>
  );
}
