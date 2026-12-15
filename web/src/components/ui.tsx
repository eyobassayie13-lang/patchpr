import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes } from "react";

export function cx(...classes: (string | false | null | undefined)[]): string {
  return classes.filter(Boolean).join(" ");
}

export function Card({ title, description, actions, updatedAt, children }: {
  title: string;
  description?: string;
  actions?: ReactNode;
  updatedAt?: Date | null;
  children: ReactNode;
}) {
  return (
    <section className="rounded-xl border border-line bg-panel" aria-label={title}>
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-5 py-4">
        <div>
          <h2 className="text-sm font-semibold text-fg">{title}</h2>
          {description && <p className="mt-0.5 text-xs text-muted">{description}</p>}
          {updatedAt && (
            <p className="mt-1 text-[10px] text-faint">
              Updated <time dateTime={updatedAt.toISOString()}>{updatedAt.toLocaleTimeString()}</time>
            </p>
          )}
        </div>
        {actions}
      </header>
      <div className="px-5 py-4">{children}</div>
    </section>
  );
}

type Variant = "primary" | "secondary" | "ghost" | "danger";

export function Button({ variant = "secondary", className, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant }) {
  return (
    <button
      {...props}
      className={cx(
        "inline-flex h-8 items-center justify-center gap-1.5 rounded-md px-3 text-xs font-medium transition-colors",
        "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent disabled:cursor-not-allowed disabled:opacity-50",
        variant === "primary" && "bg-fg text-bg hover:bg-fg/85",
        variant === "secondary" && "border border-line bg-raised text-fg hover:bg-line",
        variant === "ghost" && "text-muted hover:bg-raised hover:text-fg",
        variant === "danger" && "text-danger hover:bg-danger/10",
        className,
      )}
    />
  );
}

export function Input({ className, ...props }: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      {...props}
      className={cx(
        "h-8 w-full min-w-0 rounded-md border border-line bg-bg px-2.5 text-xs text-fg placeholder:text-faint",
        "focus:border-accent focus:outline-none",
        className,
      )}
    />
  );
}

export function Select({ className, ...props }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      {...props}
      className={cx(
        "h-8 rounded-md border border-line bg-bg px-2 text-xs text-fg focus:border-accent focus:outline-none",
        className,
      )}
    />
  );
}

export function Field({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return (
    <label className={cx("flex min-w-0 flex-col gap-1", className)}>
      <span className="text-[11px] font-medium text-muted">{label}</span>
      {children}
    </label>
  );
}

const TONES = {
  green: "bg-ok/10 text-ok ring-ok/25",
  amber: "bg-warn/10 text-warn ring-warn/25",
  red: "bg-danger/10 text-danger ring-danger/25",
  blue: "bg-accent/10 text-accent ring-accent/25",
  gray: "bg-raised text-muted ring-line",
} as const;

export type Tone = keyof typeof TONES;

export function Badge({ tone = "gray", children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span title={title} className={cx("inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset", TONES[tone])}>
      {children}
    </span>
  );
}

export function ErrorText({ children }: { children: ReactNode }) {
  if (!children) return null;
  return <p role="alert" className="text-xs text-danger">{children}</p>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="py-6 text-center text-xs text-faint">{children}</p>;
}

export function jobTone(status: string): Tone {
  if (status === "pr_created" || status === "verified" || status === "no_changes") return "green";
  if (status === "failed") return "red";
  if (status === "needs_review" || status === "no_impact") return "amber";
  if (status === "running" || status === "queued" || status === "pending") return "blue";
  return "gray"; // includes "cancelled": muted, neither success nor failure
}

export function repoTone(status: string): Tone {
  if (status === "verified") return "green";
  if (status === "rejected") return "red";
  if (status === "pending") return "amber";
  return "gray";
}

export function SuccessText({ children }: { children: ReactNode }) {
  if (!children) return null;
  return <p role="status" className="text-xs text-ok">{children}</p>;
}

export function Loading({ label = "Loading…" }: { label?: string }) {
  return (
    <div role="status" aria-live="polite" className="space-y-2 py-2">
      <span className="sr-only">{label}</span>
      <div className="h-3 w-2/3 animate-pulse rounded bg-raised" />
      <div className="h-3 w-1/2 animate-pulse rounded bg-raised" />
    </div>
  );
}
