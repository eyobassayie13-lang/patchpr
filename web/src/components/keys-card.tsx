"use client";

import { useState, type FormEvent } from "react";

import { formatTime, KEY_PLACEHOLDERS, MODELS, PROVIDER_LABELS, type Provider, type ProviderKey } from "./api";
import { Badge, Button, Card, Empty, ErrorText, Field, Input, Loading, Select, SuccessText } from "./ui";
import { mutate, useFlash, useResource } from "./use-resource";

export function KeysCard({ refreshKey, onSignedOut }: { refreshKey: number; onSignedOut: () => void }) {
  const { data, error, loading, loadedAt, reload } = useResource<{ keys: ProviderKey[] }>("/api/keys", refreshKey, onSignedOut);
  const [success, flash] = useFlash();
  const [deleting, setDeleting] = useState<string | null>(null);
  const [provider, setProvider] = useState<Provider>("groq");
  const [model, setModel] = useState(MODELS.groq[0]);
  const [key, setKey] = useState("");
  const [formError, setFormError] = useState("");
  const [busy, setBusy] = useState(false);

  async function save(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const apiKey = key;
    setKey(""); // never keep the key in the page longer than the request
    setBusy(true);
    setFormError("");
    const result = await mutate(onSignedOut, `/api/keys/${provider}`, { method: "PUT", body: { api_key: apiKey, model } });
    setBusy(false);
    setFormError(result.error);
    if (!result.error) {
      flash(`${PROVIDER_LABELS[provider]} key validated and saved.`);
      reload();
    }
  }

  async function remove(p: string) {
    if (deleting) return;
    const label = PROVIDER_LABELS[p as Provider] ?? p;
    if (!window.confirm(`Delete the ${label} key? Jobs will fail until a key is saved again.`)) return;
    setDeleting(p);
    const result = await mutate(onSignedOut, `/api/keys/${p}`, { method: "DELETE" });
    setDeleting(null);
    setFormError(result.error);
    if (!result.error) {
      flash(`${label} key deleted.`);
      reload();
    }
  }

  const keys = data?.keys ?? [];
  return (
    <Card
      title="AI provider keys"
      description="Bring your own key. Validated, encrypted at rest, never shown again."
      updatedAt={loadedAt}
    >
      {loading && <Loading label="Loading keys" />}
      <ErrorText>{error}</ErrorText>
      {data && keys.length === 0 && <Empty>No key yet. Jobs need one to generate patches.</Empty>}
      <ul className="divide-y divide-line">
        {keys.map((k) => (
          <li key={k.provider} className="flex items-center gap-3 py-2.5">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-medium text-fg">{PROVIDER_LABELS[k.provider] ?? k.provider}</span>
                <span className="font-mono text-[11px] text-muted">••••{k.last4}</span>
                <Badge tone={k.status === "active" ? "green" : "red"}>{k.status}</Badge>
              </div>
              <p className="mt-0.5 truncate text-[11px] text-faint">
                {k.model ?? "default model"} · verified {formatTime(k.last_verified_at)}
              </p>
            </div>
            <Button
              variant="danger"
              onClick={() => remove(k.provider)}
              disabled={deleting !== null}
              aria-label={`Delete ${PROVIDER_LABELS[k.provider] ?? k.provider} key`}
            >
              {deleting === k.provider ? "Deleting…" : "Delete"}
            </Button>
          </li>
        ))}
      </ul>

      <form onSubmit={save} className="mt-3 grid grid-cols-2 gap-2 border-t border-line pt-4">
        <Field label="Provider">
          <Select
            value={provider}
            onChange={(e) => {
              const p = e.target.value as Provider;
              setProvider(p);
              setModel(MODELS[p][0]);
            }}
          >
            {(Object.keys(PROVIDER_LABELS) as Provider[]).map((p) => (
              <option key={p} value={p}>{PROVIDER_LABELS[p]}</option>
            ))}
          </Select>
        </Field>
        <Field label="Model">
          <Select value={model} onChange={(e) => setModel(e.target.value)}>
            {MODELS[provider].map((m) => (
              <option key={m} value={m}>{m}</option>
            ))}
          </Select>
        </Field>
        <Field label="API key" className="col-span-2">
          <Input
            type="password"
            autoComplete="off"
            spellCheck={false}
            placeholder={KEY_PLACEHOLDERS[provider]}
            value={key}
            onChange={(e) => setKey(e.target.value)}
            className="font-mono"
          />
        </Field>
        <div className="col-span-2 flex items-center justify-between gap-2">
          <div>
            <ErrorText>{formError}</ErrorText>
            <SuccessText>{success}</SuccessText>
          </div>
          <Button type="submit" variant="primary" disabled={busy || !key.trim()} className="ml-auto">
            {busy ? "Validating…" : keys.some((k) => k.provider === provider) ? "Rotate key" : "Save key"}
          </Button>
        </div>
      </form>
    </Card>
  );
}
