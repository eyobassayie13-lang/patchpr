"use client";

import { Fragment, useState } from "react";

import { formatTime, MAX_ATTEMPTS, RETRYABLE_JOB_STATUSES, type Job, type JobDetail } from "./api";
import { isActiveJob, jobsPollDelay } from "./polling";
import { RunMigrationDialog } from "./run-migration-dialog";
import { Badge, Button, Card, Empty, ErrorText, jobTone, Loading, SuccessText } from "./ui";
import { mutate, useFlash, useResource } from "./use-resource";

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
  const [retrying, setRetrying] = useState<string | null>(null);
  const [dialog, setDialog] = useState(false);

  async function toggle(job: Job) {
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
    const result = await mutate<JobDetail>(onSignedOut, `/api/jobs/${encodeURIComponent(job.id)}`, { method: "GET" });
    setDetails((d) => ({ ...d, [job.id]: result.data ?? result.error }));
  }

  async function retry(job: Job) {
    if (retrying) return;
    setRetrying(job.id);
    setActionError("");
    const result = await mutate(onSignedOut, `/api/jobs/${encodeURIComponent(job.id)}/retry`, { method: "POST" });
    setRetrying(null);
    setActionError(result.error);
    if (!result.error) {
      flash("Job re-queued.");
      reload();
    }
  }

  const jobs = data?.jobs ?? [];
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
                          {job.pull_request?.github_pr_url && (
                            <a
                              href={job.pull_request.github_pr_url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="rounded-md px-2 py-1 font-medium text-accent hover:bg-accent/10"
                            >
                              PR{job.pull_request.pr_number ? ` #${job.pull_request.pr_number}` : ""} ↗
                            </a>
                          )}
                          {job.status === "pr_created" && !job.pull_request && job.pull_request_error && (
                            <span className="px-2 text-[11px] text-faint" title="The PR link could not be loaded. Refresh to retry.">
                              PR link unavailable
                            </span>
                          )}
                          {canRetry && (
                            <Button variant="secondary" onClick={() => retry(job)} disabled={retrying !== null}>
                              {retrying === job.id ? "Retrying…" : "Retry"}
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

function JobDetails({ job, detail }: { job: Job; detail: JobDetail | string | undefined }) {
  if (detail === undefined) return <p className="text-[11px] text-faint">Loading…</p>;
  if (typeof detail === "string") return <ErrorText>{detail}</ErrorText>;
  const current = detail.job ?? job;
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      <div className="space-y-1 text-[11px]">
        <p className="text-faint">Job <span className="font-mono text-muted">{current.id}</span></p>
        {current.base_branch && <p className="text-faint">Base branch <span className="font-mono text-muted">{current.base_branch}</span></p>}
        {current.error_stage && (
          <p className="text-faint">Stage <span className="font-mono text-warn">{current.error_stage}</span></p>
        )}
        {current.error_message && (
          <p className="whitespace-pre-wrap break-words rounded-md border border-line bg-panel p-2 font-mono text-[11px] text-muted">
            {current.error_message}
          </p>
        )}
        {detail.pull_request && (
          <p className="text-faint">
            Branch <span className="font-mono text-muted">{detail.pull_request.branch_name}</span>
          </p>
        )}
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
  );
}
