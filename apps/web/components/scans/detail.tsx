"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { type CBOMVersion, versionFilters } from "../../src/cbom";
import { type Scan, scanActive, scanLabels, utcLabel } from "../../src/scans";
import { workspaceRequest } from "../../src/workspace";
import { PageHeading } from "../layout/page-heading";
import { Button } from "../ui/primitives";
import { RecordState, RegistryCard } from "../workspace/records";
import { handleWorkspaceError, useWorkspace } from "../workspace/session";
import { ScanResults } from "./results";

type ScanDetailProps = { id: string; historyHref: string; initialAsset?: string };

export function ScanDetail(props: ScanDetailProps) {
  const session = useWorkspace();
  if (session.active.role === "viewer") {
    return <><PageHeading title="Scan details" description={session.active.name} />
      <p role="alert">Scan access requires an administrator or analyst.</p></>;
  }
  return <ScanDetailContent {...props} />;
}

function ScanDetailContent({ id, historyHref, initialAsset }: ScanDetailProps) {
  const session = useWorkspace();
  const path = `scans/${id}`;
  const [record, setRecord] = useState<{ value?: Scan; error?: string }>();
  const [revision, setRevision] = useState(0);
  const [cancelError, setCancelError] = useState("");
  const [busy, setBusy] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const polling = useRef<AbortController | null>(null);
  const pendingCancel = useRef<AbortController | null>(null);
  useEffect(() => { heading.current?.focus(); }, []);
  useEffect(() => () => pendingCancel.current?.abort(), []);
  useEffect(() => {
    const request = new AbortController();
    polling.current = request;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const value = await workspaceRequest<Scan>(path, { session, signal: request.signal });
        if (request.signal.aborted) return;
        setRecord({ value });
        // Recheck retained reports at the deadline, while keeping terminal views quiet.
        if (scanActive(value.status)) {
          timer = setTimeout(() => { void poll(); }, 1_500);
        } else if (value.evidence_status === "available" && value.evidence_expires_at) {
          const remaining = Date.parse(value.evidence_expires_at) - Date.now();
          timer = setTimeout(() => { void poll(); }, Math.min(2_147_000_000, Math.max(1_500, remaining)));
        }
      } catch (error) {
        if (!request.signal.aborted) setRecord({ error: handleWorkspaceError(error) });
      }
    }
    void poll();
    return () => { request.abort(); clearTimeout(timer); };
  }, [path, revision, session]);

  async function cancel() {
    if (pendingCancel.current) return;
    polling.current?.abort();
    const request = new AbortController();
    pendingCancel.current = request;
    setBusy(true);
    setCancelError("");
    try {
      const value = await workspaceRequest<Scan>(`${path}/cancel`, { session, method: "POST", signal: request.signal });
      if (!request.signal.aborted) setRecord({ value });
    } catch (error) {
      if (!request.signal.aborted) setCancelError(handleWorkspaceError(error));
    } finally {
      if (!request.signal.aborted) {
        pendingCancel.current = null;
        setBusy(false);
        setRevision((count) => count + 1);
      }
    }
  }

  const scan = record?.value;
  const canCancel = scan && scanActive(scan.status) && !scan.cancel_requested_at &&
    (session.active.role === "admin" || scan.requested_by === session.user_id);
  return <div className="scan-stack">
    <Link href={historyHref} prefetch={false}>Back to scans</Link>
    <PageHeading title="Scan details" description={session.active.name} headingRef={heading}
      actions={<Button disabled={busy} onClick={() => setRevision((count) => count + 1)}>Refresh scan</Button>} />
    {cancelError && <p role="alert" className="registry-error">{cancelError}</p>}
    {!scan ? <RecordState result={record} loading="Loading scan status." /> : <>
      <nav className="section-links" aria-label="Scan sections">
        <a href="#scan-summary">Summary</a><a href="#scan-attempts">Attempts</a><a href="#scan-results">Results</a>
      </nav>
      <div id="scan-summary" tabIndex={-1}><RegistryCard title="Summary">
        <p role="status">Status <strong>{scanLabels[scan.status]}</strong>
          {scanActive(scan.status) && scan.cancel_requested_at && " · Cancellation requested"}</p>
        {canCancel && <Button disabled={busy} onClick={() => { void cancel(); }}>
          {busy ? "Requesting cancellation…" : "Cancel scan"}
        </Button>}
        {scan.evidence_status === "available" && scan.report && (scan.status === "completed" || scan.status === "partial") &&
          <div className="scan-filters">
            <Link className="button" href={`/inventory?${new URLSearchParams({ application_id: scan.scope.application_id, scan_id: scan.id })}`}
              prefetch={false}>Open crypto inventory</Link>
            <PublishScanCBOM id={scan.id} />
          </div>}
        <dl className="evidence-details">
          <div><dt>Scan ID</dt><dd><code>{scan.id}</code></dd></div>
          <div><dt>Application</dt><dd><Link href={`/applications/${scan.scope.application_id}`} prefetch={false}>
            {scan.scope.application_id}</Link></dd></div>
          <div><dt>Repository ID</dt><dd><code>{scan.scope.repository_id}</code></dd></div>
          <div><dt>Snapshot</dt><dd><code>{scan.scope.snapshot}</code></dd></div>
          <div><dt>Authorization ID</dt><dd><code>{scan.scope.authorization_id}</code></dd></div>
          <ScanTime label="Authorization expires" value={scan.scope.authorization_expires_at} />
          <ScanTime label="Queued" value={scan.queued_at} />
          <ScanTime label="Started" value={scan.started_at} />
          <ScanTime label="Finished" value={scan.finished_at} />
          <ScanTime label="Cancellation requested" value={scan.cancel_requested_at} />
          <ScanTime label="Evidence expires" value={scan.evidence_expires_at} />
          {scan.failure_code && <div><dt>Failure</dt><dd>{scan.failure_code.replaceAll("_", " ")}</dd></div>}
        </dl>
      </RegistryCard></div>
      <div id="scan-attempts" tabIndex={-1}><RegistryCard title="Attempts">
        {scan.attempts.length ? <ol className="registry-list">{scan.attempts.map((attempt) => <li key={attempt.id}>
          <div><strong>Attempt {attempt.number} · {attempt.status === "lease_expired" ? "Lease expired" : scanLabels[attempt.status]}</strong>
            <code>{attempt.id}</code><span>Claimed {utcLabel(attempt.claimed_at)}</span>
            {attempt.finished_at && <span>Finished {utcLabel(attempt.finished_at)}</span>}
            {attempt.failure_code && <span>{attempt.failure_code.replaceAll("_", " ")}</span>}
          </div>
        </li>)}</ol> : <p>No attempts have been claimed.</p>}
      </RegistryCard></div>
      <div id="scan-results" tabIndex={-1}>
        {scan.evidence_status === "available" && scan.report ? <ScanResults scan={scan} initialAsset={initialAsset} /> :
          <RegistryCard title="Results"><p role="status">
            {scan.evidence_status === "expired" ? "The evidence retention period has ended." : "This scan has no published evidence."}
          </p></RegistryCard>}
      </div>
    </>}
  </div>;
}

function PublishScanCBOM({ id }: { id: string }) {
  const session = useWorkspace();
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);

  async function publish() {
    if (pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    setError("");
    try {
      const version = await workspaceRequest<CBOMVersion>(`scans/${id}/cbom-versions`, { method: "POST", session, signal: request.signal });
      if (!request.signal.aborted) router.push(`/cbom/${version.id}?${versionFilters(version.application_id, version.repository_id)}`);
    } catch (cause) {
      if (!request.signal.aborted) { setError(handleWorkspaceError(cause)); setBusy(false); }
    } finally {
      pending.current = null;
    }
  }
  return <div>
    <Button disabled={busy} onClick={() => { void publish(); }}>{busy ? "Publishing CBOM…" : "Publish CBOM"}</Button>
    {error && <p className="registry-error" role="alert">{error}</p>}
  </div>;
}

function ScanTime({ label, value }: { label: string; value: string | null }) {
  return <div><dt>{label}</dt><dd>{value ? <time dateTime={value}>{utcLabel(value)}</time> : "—"}</dd></div>;
}
