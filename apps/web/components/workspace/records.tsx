"use client";

import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { AsyncBoundary } from "../shared/async-boundary";
import { Button, Card, Input, Select } from "../ui/primitives";
import { handleWorkspaceError, useWorkspace } from "./session";
import { type Application, type Page, WorkspaceError, workspaceRequest } from "../../src/workspace";

export function useRecord<T>(path: string | null, revision: number) {
  const session = useWorkspace();
  const [result, setResult] = useState<{ path: string; value?: T; error?: string; errorStatus?: number }>();
  useEffect(() => {
    if (path === null) return;
    const abort = new AbortController();
    workspaceRequest<T>(path, { session, signal: abort.signal }).then((value) => {
      if (!abort.signal.aborted) setResult({ path, value });
    }, (error) => {
      if (!abort.signal.aborted) setResult({
        path, error: handleWorkspaceError(error), errorStatus: error instanceof WorkspaceError ? error.status : undefined,
      });
    });
    return () => abort.abort();
  }, [path, revision, session]);
  return result?.path === path ? result : undefined;
}

export function RecordState({ result, loading }: { result?: { error?: string }; loading: string }) {
  if (result?.error) return <p className="registry-error" role="alert">{result.error}</p>;
  return <AsyncBoundary status="loading" message={loading} />;
}

export function ScopedForm<T>({ label, path, method = "POST", fields, onSave, children }: {
  label: string; path: string; method?: "POST" | "PATCH"; fields: (data: FormData) => object;
  onSave: (record: T) => void; children: ReactNode;
}) {
  const session = useWorkspace();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const summary = useRef<HTMLDivElement>(null);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);
  useEffect(() => { if (error) summary.current?.focus(); }, [error]);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current) return;
    const abort = new AbortController();
    pending.current = abort;
    setBusy(true);
    setError("");
    const form = event.currentTarget;
    try {
      const value = await workspaceRequest<T>(path, { method, body: fields(new FormData(form)), session, signal: abort.signal });
      if (!abort.signal.aborted) {
        if (method === "POST") form.reset();
        onSave(value);
      }
    } catch (error) {
      if (!abort.signal.aborted) setError(handleWorkspaceError(error));
    } finally {
      if (!abort.signal.aborted) setBusy(false);
      pending.current = null;
    }
  }
  return <form className="workspace-form" method="post" onSubmit={save}>
    {children}
    {error && <div tabIndex={-1} ref={summary}><AsyncBoundary status="failed" message={error} /></div>}
    <Button className="primary-button" type="submit" disabled={busy}>{busy ? "Saving…" : label}</Button>
  </form>;
}

export function ApplicationForm({ record, onSave }: { record?: Application; onSave: () => void }) {
  return <ScopedForm path={record ? `applications/${record.id}` : "applications"} method={record ? "PATCH" : "POST"}
    label={record ? "Save changes" : "Register application"} fields={Object.fromEntries} onSave={onSave}>
    <label>Application name<Input name="name" defaultValue={record?.name} maxLength={120} required /></label>
    <label>Owner<Input name="owner" defaultValue={record?.owner} maxLength={120} required /></label>
    <label>Environment<Input name="environment" defaultValue={record?.environment} maxLength={120} required /></label>
    <label>Criticality<Select name="criticality" defaultValue={record?.criticality ?? "medium"}>
      <option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option>
    </Select></label>
    <label>Sensitivity<Select name="sensitivity" defaultValue={record?.sensitivity ?? "internal"}>
      <option value="public">Public</option><option value="internal">Internal</option><option value="confidential">Confidential</option><option value="restricted">Restricted</option>
    </Select></label>
    <label>Confidentiality end date<Input name="confidentiality_until" type="date" defaultValue={record?.confidentiality_until} required /></label>
  </ScopedForm>;
}

export function usePagedRecord<T>(path: string, revision: number, options: { initialCursor?: string; label?: string } = {}) {
  const [history, setHistory] = useState<string[]>([]);
  const [initialCursor, setInitialCursor] = useState(options.initialCursor);
  const cursor = history.at(-1) ?? initialCursor;
  const separator = path.includes("?") ? "&" : "?";
  const result = useRecord<Page<T>>(cursor ? `${path}${separator}cursor=${encodeURIComponent(cursor)}` : path, revision);
  const next = result?.value?.next_cursor;
  return {
    result,
    cursor,
    reset: () => { setHistory([]); setInitialCursor(undefined); },
    controls: (cursor || next) && <nav className="pagination" aria-label={options.label ?? "Result pages"}>
      <Button disabled={!cursor} onClick={() => {
        if (history.length) setHistory((pages) => pages.slice(0, -1));
        else setInitialCursor(undefined);
      }}>{initialCursor && !history.length ? "First page" : "Previous"}</Button>
      <Button disabled={!next} onClick={() => { if (next) setHistory((pages) => [...pages, next]); }}>Next</Button>
    </nav>,
  };
}

export function RegistryCard({ title, children }: { title: string; children: ReactNode }) {
  return <Card className="registry-card"><h2>{title}</h2>{children}</Card>;
}
