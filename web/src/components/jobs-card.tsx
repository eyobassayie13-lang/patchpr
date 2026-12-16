"use client";

import { Fragment, useEffect, useRef, useState } from "react";

import {
  CANCELLABLE_JOB_STATUSES,
  formatTime,
  MAX_ATTEMPTS,
  RETRYABLE_JOB_STATUSES,
  type BreakingChange,
  type CheckResult,
  type Job,
  type JobDetail,
  type JobEvent,
} from "./api";
import { isActiveJob, jobsPollDelay } from "./polling";
import { RunMigrationDialog } from "./run-migration-dialog";
import { Badge, Button, Card, cx, Empty, ErrorText, jobTone, Loading, SuccessText, type Tone } from "./ui";
import { mutate, useFlash, useResource } from "./use-resource";

/** Fields whose change means the open job's details (events, checks) may have changed too. */
function jobSignature(job: Job): string {
  return `${job.status}|${job.attempts}|${job.tokens_used}|${job.updated_at}`;
}

export function JobsCard({ refreshKey, onSignedOut }: { refreshKey: number; onSignedOut: () => void }) {
  const { data, error, loading, loadedAt, reload } = useResource<{ jobs: Job[] }>(
    "/api/jobs?limit=25",
    refreshKey,
    onSignedOut,
    jobsPollDelay, // only while a job can still change state
  );
  const [success, flash] = useFlash();
  const [open, setOpen] = useState<string | null>(null);
  const [details, setDetails] = useState<Record<string, JobDetail | string>>({});
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState<{ id: string; action: "retry" | "cancel" } | null>(null);
  const [dialog, setDialog] = useState(false);
  const fetchedFor = useRef<string | null>(null); // `${jobId}#${signature}` of the last detail fetch

  const jobs = data?.jobs ?? [];
  const openJob = open ? jobs.find((j) => j.id === open) : undefined;
  const openSignature = openJob ? jobSignature(openJob) : null;

  // Loads the open job's details, and loads them again whenever polling shows the job changed.
  useEffect(() => {
    if (!open || !openSignature) return;
    const key = `${open}#${openSignature}`;
    if (fetchedFor.current === key) return;
    fetchedFor.current = key;
    let cancelled = false;
    let done = false;
    void mutate<JobDetail>(onSignedOut, `/api/jobs/${encodeURIComponent(open)}`, { method: "GET" }).then((result) => {
      done = true;
      if (cancelled) return;
      // A failed refresh keeps the details already shown; a failed first load shows the error.
      setDetails((d) => ({ ...d, [open]: result.data ?? (typeof d[open] === "object" ? d[open] : result.error) }));
    });
    return () => {
      cancelled = true;
      if (!done) fetchedFor.current = null; // superseded before it finished: allow a new fetch
    };
  }, [open, openSignature, onSignedOut]);

  function toggle(job: Job) {
    fetchedFor.current = null;
    if (open === job.id) {
      setOpen(null);
      return;
    }
    setOpen(job.id);
    setDetails((d) => {
      const { [job.id]: _stale, ...rest } = d; // always show fresh events
      void _stale;
      return rest;
    });
  }

  async function runAction(job: Job, action: "retry" | "cancel") {
    if (busy) return;
    if (action === "cancel" && !window.confirm(`Cancel the ${job.status} job for ${job.repo_slug}? It will not run.`)) return;
    setBusy({ id: job.id, action });
    setActionError("");
    const result = await mutate(onSignedOut, `/api/jobs/${encodeURIComponent(job.id)}/${action}`, { method: "POST" });
    setBusy(null);
    setActionError(result.error);
    if (!result.error) {
      flash(action === "retry" ? "Job re-queued." : "Job cancelled.");
      reload();
    }
  }

  const active = jobs.some((j) => isActiveJob(j.status));
  return (
    <Card
      title="Migration jobs"
      description="Pushes that change your spec start a job; verified migrations open a pull request."
      actions={
        <div className="flex items-center gap-2">
          {active && <Badge tone="blue">live</Badge>}
          <Button variant="primary" onClick={() => setDialog(true)}>Run migration</Button>
        </div>
      }
      updatedAt={loadedAt}
    >
      {loading && <Loading label="Loading jobs" />}
      <ErrorText>{error || actionError}</ErrorText>
      <SuccessText>{success}</SuccessText>
      {data && jobs.length === 0 && <Empty>No jobs yet. Push a change to your OpenAPI spec, or run one manually.</Empty>}
      {jobs.length > 0 && (
        <div className="-mx-5 overflow-x-auto">
          <table className="w-full min-w-[560px] text-left text-xs">
            <thead className="text-[11px] text-faint">
              <tr className="border-b border-line">
                <th className="px-5 py-2 font-medium">Status</th>
                <th className="py-2 font-medium">Repository</th>
                <th className="py-2 text-right font-medium">Attempts</th>
                <th className="py-2 text-right font-medium">Tokens</th>
                <th className="py-2 pl-4 font-medium">Created</th>
                <th className="px-5 py-2 text-right font-medium">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {jobs.map((job) => {
                const canRetry = RETRYABLE_JOB_STATUSES.has(job.status) && job.attempts < MAX_ATTEMPTS;
                const canCancel = CANCELLABLE_JOB_STATUSES.has(job.status);
                const detail = details[job.id];
                return (
                  <Fragment key={job.id}>
                    <tr className="border-b border-line/60 align-middle">
                      <td className="px-5 py-2.5">
                        <Badge tone={jobTone(job.status)}>{job.status.replace(/_/g, " ")}</Badge>
                      </td>
                      <td className="max-w-[180px] truncate py-2.5 font-mono text-fg">{job.repo_slug}</td>
                      <td className="py-2.5 text-right tabular-nums text-muted">{job.attempts}</td>
                      <td className="py-2.5 text-right tabular-nums text-muted">{job.tokens_used.toLocaleString()}</td>
                      <td className="whitespace-nowrap py-2.5 pl-4 text-muted">{formatTime(job.created_at)}</td>
                      <td className="px-5 py-2.5">
                        <div className="flex items-center justify-end gap-1">
                          {job.pull_request?.github_pr_url && (() => {
                            const draft = job.status === "needs_review" && job.pull_request.status === "draft";
                            return (
                              <a
                                href={job.pull_request.github_pr_url}
                                target="_blank"
                                rel="noopener noreferrer"
                                title={draft ? "Draft PR: unverified changes that need human review before merging" : undefined}
                                className={cx(
                                  "rounded-md px-2 py-1 font-medium",
                                  draft ? "text-warn hover:bg-warn/10" : "text-accent hover:bg-accent/10",
                                )}
                              >
                                {draft ? "Draft PR" : "PR"}
                                {job.pull_request.pr_number ? ` #${job.pull_request.pr_number}` : ""} ↗
                              </a>
                            );
                          })()}
                          {job.status === "pr_created" && !job.pull_request && job.pull_request_error && (
                            <span className="px-2 text-[11px] text-faint" title="The PR link could not be loaded. Refresh to retry.">
                              PR link unavailable
                            </span>
                          )}
                          {canCancel && (
                            <Button variant="danger" onClick={() => runAction(job, "cancel")} disabled={busy !== null}>
                              {busy?.id === job.id && busy.action === "cancel" ? "Cancelling…" : "Cancel"}
                            </Button>
                          )}
                          {canRetry && (
                            <Button variant="secondary" onClick={() => runAction(job, "retry")} disabled={busy !== null}>
                              {busy?.id === job.id && busy.action === "retry" ? "Retrying…" : "Retry"}
                            </Button>
                          )}
                          <Button variant="ghost" onClick={() => toggle(job)} aria-expanded={open === job.id}>
                            {open === job.id ? "Hide" : "Details"}
                          </Button>
                        </div>
                      </td>
                    </tr>
                    {open === job.id && (
                      <tr className="border-b border-line/60 bg-bg/40">
                        <td colSpan={6} className="px-5 py-3">
                          <JobDetails job={job} detail={detail} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {dialog && (
        <RunMigrationDialog
          onClose={() => setDialog(false)}
          onCreated={(duplicate) => {
            setDialog(false);
            flash(duplicate ? "That job already exists; showing it below." : "Job queued.");
            reload();
          }}
          onSignedOut={onSignedOut}
        />
      )}
    </Card>
  );
}

// --- Details panel -------------------------------------------------------------------------------

const STAGE_LABELS: Record<string, string> = {
  token_budget: "AI token budget",
  verification: "Verification",
  clone: "Repository clone",
  auth: "GitHub authentication",
  sandbox: "Sandbox",
  retry_limit: "Retry limit",
  spec_fetch: "Spec download",
};

const CHECK_TONES: Record<string, Tone> = { passed: "green", failed: "red", timed_out: "amber", skipped: "gray" };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

/** Details of the newest event that reported a migration result (checks or changes). */
function latestResult(events: JobEvent[]): Record<string, unknown> | null {
  for (let i = events.length - 1; i >= 0; i--) {
    const details = events[i].details;
    if (isRecord(details) && (Array.isArray(details.checks) || Array.isArray(details.changes))) return details;
  }
  return null;
}

function latestReason(events: JobEvent[]): string | null {
  for (let i = events.length - 1; i >= 0; i--) {
    const reason = isRecord(events[i].details) ? text(events[i].details.reason) : null;
    if (reason) return reason;
  }
  return null;
}

function JobDetails({ job, detail }: { job: Job; detail: JobDetail | string | undefined }) {
  if (detail === undefined) return <p className="text-[11px] text-faint">Loading…</p>;
  if (typeof detail === "string") return <ErrorText>{detail}</ErrorText>;
  const current = detail.job ?? job;
  const result = latestResult(detail.events);
  const checks = (Array.isArray(result?.checks) ? result.checks : []).filter(isRecord) as CheckResult[];
  const changes = (Array.isArray(result?.changes) ? result.changes : []).filter(isRecord) as BreakingChange[];
  const baselineChecks = (Array.isArray(result?.baseline_checks) ? result.baseline_checks : []).filter(isRecord) as CheckResult[];
  const files = (Array.isArray(result?.modified_files) ? result.modified_files : []).filter(
    (f): f is string => typeof f === "string",
  );
  const reason = latestReason(detail.events);
  return (
    <div className="space-y-4">
      {(current.error_stage || current.error_message) && <ErrorCallout job={current} />}
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1 text-[11px]">
          <p className="text-faint">Job <span className="font-mono text-muted">{current.id}</span></p>
          {current.base_branch && <p className="text-faint">Base branch <span className="font-mono text-muted">{current.base_branch}</span></p>}
          {detail.pull_request && (
            <p className="text-faint">
              Branch <span className="font-mono text-muted">{detail.pull_request.branch_name}</span>
            </p>
          )}
          {result && (
            <p className="text-faint">
              {typeof result.targets_found === "number" && <>Targets <span className="text-muted">{result.targets_found}</span> · </>}
              {typeof result.edits_applied_count === "number" && <>Edits <span className="text-muted">{result.edits_applied_count}</span> · </>}
              Verification{" "}
              <span className={result.verification_passed === true ? "text-ok" : "text-muted"}>
                {result.verification_passed === true ? "passed" : "not passed"}
              </span>
            </p>
          )}
          {reason && !current.error_message && <p className="whitespace-pre-wrap break-words text-muted">{reason}</p>}
        </div>
        <ol className="space-y-1.5 border-l border-line pl-3">
          {detail.events.length === 0 && <li className="text-[11px] text-faint">No events yet.</li>}
          {detail.events.map((event) => (
            <li key={event.id} className="text-[11px]">
              <span className="font-mono text-fg">{event.event_type}</span>
              <span className="ml-2 text-faint">{formatTime(event.created_at)}</span>
            </li>
          ))}
        </ol>
      </div>
      {changes.length > 0 && <ChangesSection changes={changes} />}
      {files.length > 0 && (
        <section aria-label="Modified files">
          <h3 className="mb-1.5 text-[11px] font-medium text-muted">Modified files</h3>
          <div className="flex flex-wrap gap-1.5">
            {files.map((file) => (
              <code key={file} className="rounded bg-raised px-1.5 py-0.5 font-mono text-[11px] text-fg">{file}</code>
            ))}
          </div>
        </section>
      )}
      {(checks.length > 0 || baselineChecks.length > 0) && (
        <VerificationProof
          baseline={baselineChecks}
          checks={checks}
          verdict={text(result?.baseline_verdict)}
          summary={text(result?.baseline_summary)}
        />
      )}
    </div>
  );
}

function ErrorCallout({ job }: { job: Job }) {
  const stage = job.error_stage ? STAGE_LABELS[job.error_stage] ?? job.error_stage.replace(/_/g, " ") : null;
  const failed = job.status === "failed";
  return (
    <div
      role="alert"
      className={cx(
        "rounded-md border p-3 text-[11px]",
        failed ? "border-danger/30 bg-danger/5" : "border-warn/30 bg-warn/5",
      )}
    >
      <p className={cx("font-medium", failed ? "text-danger" : "text-warn")}>
        {failed ? "Failed" : "Needs attention"}
        {stage && <> at <span className="font-mono">{stage}</span></>}
      </p>
      {job.error_message && (
        <p className="mt-1 whitespace-pre-wrap break-words font-mono text-muted">{job.error_message}</p>
      )}
    </div>
  );
}

function ChangesSection({ changes }: { changes: BreakingChange[] }) {
  return (
    <section aria-label="Breaking changes">
      <h3 className="mb-1.5 text-[11px] font-medium text-muted">Breaking changes ({changes.length})</h3>
      <ul className="space-y-1.5">
        {changes.map((change, i) => (
          <li key={i} className="rounded-md border border-line bg-panel p-2 text-[11px]">
            <div className="flex flex-wrap items-center gap-1.5">
              {change.method && <span className="font-mono font-semibold text-fg">{change.method.toUpperCase()}</span>}
              {change.path && <span className="break-all font-mono text-fg">{change.path}</span>}
              {change.change_type && <Badge tone="blue">{change.change_type.toLowerCase().replace(/_/g, " ")}</Badge>}
              {change.requires_review === true && <Badge tone="amber">requires review</Badge>}
            </div>
            {change.summary && <p className="mt-1 text-muted">{change.summary}</p>}
          </li>
        ))}
      </ul>
    </section>
  );
}

const VERDICTS: Record<string, { label: string; tone: Tone }> = {
  failed_before_passed_after: { label: "Before → After: failed → passed", tone: "green" },
  passed_before_and_after: { label: "Before → After: passed → passed", tone: "green" },
  still_failing: { label: "Before → After: failed → still failing", tone: "red" },
  regressed: { label: "Before → After: passed → failing", tone: "red" },
};

function VerificationProof({ baseline, checks, verdict, summary }: {
  baseline: CheckResult[];
  checks: CheckResult[];
  verdict: string | null;
  summary: string | null;
}) {
  const badge = verdict ? VERDICTS[verdict] : undefined;
  return (
    <section aria-label="Verification proof" className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-[11px] font-medium text-muted">Verification proof</h3>
        {badge ? <Badge tone={badge.tone}>{badge.label}</Badge> : <Badge tone="gray">No pre-patch baseline</Badge>}
      </div>
      {summary && <p className="text-[11px] text-muted">{summary}</p>}
      <div className="grid gap-3 lg:grid-cols-2">
        {baseline.length > 0 && <ChecksSection title="Before: pre-patch baseline" checks={baseline} />}
        {checks.length > 0 && <ChecksSection title="After: patched sandbox" checks={checks} />}
      </div>
    </section>
  );
}

function ChecksSection({ checks, title = "Sandbox checks" }: { checks: CheckResult[]; title?: string }) {
  return (
    <section aria-label={title}>
      <h3 className="mb-1.5 text-[11px] font-medium text-muted">{title}</h3>
      <ul className="space-y-2">
        {checks.map((check, i) => {
          const status = text(check.status) ?? "unknown";
          return (
            <li key={i} className="rounded-md border border-line bg-panel p-2 text-[11px]">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={CHECK_TONES[status] ?? "gray"}>{status.replace(/_/g, " ")}</Badge>
                <span className="break-all font-mono text-fg">{text(check.command) ?? text(check.name) ?? "check"}</span>
                {typeof check.duration_seconds === "number" && (
                  <span className="ml-auto tabular-nums text-faint">{check.duration_seconds.toFixed(1)}s</span>
                )}
              </div>
              {text(check.output_summary) && (
                <pre className="mt-1.5 max-h-60 overflow-auto whitespace-pre-wrap break-words rounded bg-bg p-2 font-mono text-[11px] leading-relaxed text-muted">
                  {check.output_summary}
                </pre>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
