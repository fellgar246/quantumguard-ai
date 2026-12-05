"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { type Scan, type ScanSummary, scanHistoryQuery, scanIdPattern, scanLabels, utcLabel } from "../../src/scans";
import { type Application, type Authorization, type GrantScope, workspaceRequest } from "../../src/workspace";
import { PageHeading } from "../layout/page-heading";
import { Button, Select } from "../ui/primitives";
import { RecordState, RegistryCard, usePagedRecord } from "../workspace/records";
import { handleWorkspaceError, useWorkspace } from "../workspace/session";

type HistoryView = { initialApplication: string; initialStatus: string; focusScan: string };

export function ScanHistory({ initialApplication, initialStatus, focusScan }: HistoryView) {
  const session = useWorkspace();
  if (session.active.role === "viewer") {
    return <><PageHeading title="Scans" description={session.active.name} />
      <p role="alert">Scan access requires an administrator or analyst.</p></>;
  }
  return <ScanHistoryContent key={`${initialApplication}/${initialStatus}/${focusScan}`}
    initialApplication={initialApplication} initialStatus={initialStatus} focusScan={focusScan} />;
}

function ScanHistoryContent({ initialApplication, initialStatus, focusScan }: HistoryView) {
  const session = useWorkspace();
  const [application, setApplication] = useState(initialApplication);
  const [status, setStatus] = useState(initialStatus);
  const [revision, setRevision] = useState(0);
  const restored = useRef(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const applications = usePagedRecord<Application>("applications", 0);
  const choices = applications.result?.value?.items ?? [];
  const query = scanHistoryQuery(application, status);
  const querySuffix = query.size ? `?${query}` : "";
  const path = `scans${querySuffix}`;
  const history = usePagedRecord<ScanSummary>(path, revision);
  const rows = history.result?.value?.items;
  useEffect(() => {
    if (focusScan && !restored.current && rows && !rows.some((scan) => scan.id === focusScan)) {
      heading.current?.focus();
      restored.current = true;
    }
  }, [focusScan, rows]);

  return <div className="scan-stack">
    <PageHeading title="Scans" description={session.active.name} headingRef={heading} />
    <RegistryCard title="Scan history">
      <div className="scan-filters">
        <label>Application<Select aria-label="Application" value={application} onChange={(event) => {
          history.reset(); setApplication(event.target.value);
        }}>
          <option value="">All applications</option>
          {application && !choices.some(({ id }) => id === application) && <option value={application}>{application}</option>}
          {choices.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
        </Select></label>
        <label>Status<Select aria-label="Status" value={status} onChange={(event) => { history.reset(); setStatus(event.target.value); }}>
          <option value="">All statuses</option>
          {Object.entries(scanLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </Select></label>
        <Button onClick={() => setRevision((value) => value + 1)}>Refresh scans</Button>
      </div>
      {applications.controls}
      {applications.result?.error && <p role="alert">{applications.result.error}</p>}
      {!rows ? <RecordState result={history.result} loading="Loading scans." /> : rows.length ? <>
        <div className="table-scroll" role="region" aria-label="Scan history" tabIndex={0}>
          <table className="data-table"><thead><tr><th scope="col">Scan</th><th scope="col">Application</th>
            <th scope="col">Status</th><th scope="col">Queued</th></tr></thead>
            <tbody>{rows.map((scan) => <tr key={scan.id}>
              <td><Link href={`/scans/${scan.id}${querySuffix}`} prefetch={false} ref={scan.id === focusScan ? (node) => {
                if (node && !restored.current) { node.focus(); restored.current = true; }
              } : undefined}>View scan {scan.id.slice(0, 8)}</Link></td>
              <td>{choices.find((item) => item.id === scan.scope.application_id)?.name ?? scan.scope.application_id}</td>
              <td>{scanLabels[scan.status]}</td><td><time dateTime={scan.queued_at}>{utcLabel(scan.queued_at)}</time></td>
            </tr>)}</tbody>
          </table>
        </div>
      </> : <p role="status">No scans match these filters.</p>}
      {history.controls}
    </RegistryCard>
    <RegistryCard title="Run a scan">
      {application ? <RunScan key={application} application={application} /> :
        <p>Select an application to choose an authorized repository snapshot.</p>}
    </RegistryCard>
  </div>;
}

type RepositoryGrant = Authorization & { scope: Extract<GrantScope, { kind: "repository" }> };

function RunScan({ application }: { application: string }) {
  const router = useRouter();
  const session = useWorkspace();
  const [selection, setSelection] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const errorSummary = useRef<HTMLParagraphElement>(null);
  const pending = useRef<AbortController | null>(null);
  const keys = useRef(new Map<string, string>());
  const { result, controls } = usePagedRecord<Authorization>(`applications/${application}/authorizations`, 0);
  const grants = result?.value?.items.filter((item): item is RepositoryGrant =>
    item.status === "active" && item.scope.kind === "repository") ?? [];
  const selected = grants.find((item) => item.id === selection);
  useEffect(() => () => pending.current?.abort(), []);
  useEffect(() => { if (error) errorSummary.current?.focus(); }, [error]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected || pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    setError("");
    const key = keys.current.get(selected.id) ?? crypto.randomUUID();
    keys.current.set(selected.id, key);
    try {
      const scan = await workspaceRequest<Scan>("scans", {
        session, method: "POST", body: { authorization_id: selected.id }, idempotencyKey: key, signal: request.signal,
      });
      if (!scanIdPattern.test(scan.id)) throw new Error("Invalid scan identifier");
      if (!request.signal.aborted) router.push(`/scans/${scan.id}`);
    } catch (cause) {
      if (!request.signal.aborted) {
        setError(handleWorkspaceError(cause));
        setBusy(false);
        pending.current = null;
      }
    }
  }

  if (!result?.value) return <><RecordState result={result} loading="Loading repository authorizations." />{controls}</>;
  return <>
    <form className="workspace-form" onSubmit={submit}>
      <label>Authorized snapshot<Select value={selected?.id ?? ""} required disabled={busy || grants.length === 0}
        onChange={(event) => { setSelection(event.target.value); setError(""); }}>
        <option value="">Select a repository snapshot</option>
        {grants.map((item) => <option key={item.id} value={item.id}>
          {item.scope.snapshot} · {utcLabel(item.expires_at)}
        </option>)}
      </Select></label>
      {grants.length === 0 && <p role="status">No active repository snapshot authorizations on this page.</p>}
      {selected && <dl className="evidence-details">
        <div><dt>Repository ID</dt><dd><code>{selected.scope.repository_id}</code></dd></div>
        <div><dt>Exact snapshot</dt><dd><code>{selected.scope.snapshot}</code></dd></div>
        <div><dt>Authorization expires</dt><dd><time dateTime={selected.expires_at}>{utcLabel(selected.expires_at)}</time></dd></div>
      </dl>}
      {error && <p tabIndex={-1} ref={errorSummary} className="registry-error" role="alert">{error}</p>}
      <Button className="primary-button" type="submit" disabled={busy || !selected}>{busy ? "Submitting…" : "Run scan"}</Button>
    </form>
    {controls}
  </>;
}
