"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import type { Approval } from "../../src/approvals";
import { signingPath } from "../../src/evidence";
import {
  canStartRemediation, coverageReasons, diffLines, type Remediation, remediationDenials, remediationStatus,
  sameRemediationBinding,
} from "../../src/remediations";
import { scanLabels, utcLabel } from "../../src/scans";
import { sessionChangeChannel, WorkspaceError, workspaceRequest } from "../../src/workspace";
import { Badge, Button, Card } from "../ui/primitives";
import { RecordState, useRecord } from "../workspace/records";
import { handleWorkspaceError, useWorkspace } from "../workspace/session";
import { ConfirmDialog } from "./confirm-dialog";

type Action = "start" | "refresh" | "reassess";

/**
 * Lab remediation for one approval. The patch is rendered by a fixed server template
 * over an allowlisted lab fixture; this panel only displays it as text.
 */
export function RemediationPanel({ approval, onApprovalChange }: {
  approval: Approval; onApprovalChange: (approval: Approval) => void;
}) {
  const listed = useRecord<{ items: Remediation[] }>(
    `remediations?${new URLSearchParams({ approval_id: approval.id })}`, 0,
  );
  const initial = listed?.value?.items[0];
  return <Card className="registry-card" aria-labelledby="approval-patch">
    <h2 id="approval-patch" tabIndex={-1}>Lab remediation</h2>
    {!listed?.value ? <RecordState result={listed} loading="Loading lab remediation." /> :
      <RemediationState key={initial?.id ?? "none"} approval={approval} initial={initial}
        onApprovalChange={onApprovalChange} />}
  </Card>;
}

function RemediationState({ approval, initial, onApprovalChange }: {
  approval: Approval; initial?: Remediation; onApprovalChange: (approval: Approval) => void;
}) {
  const session = useWorkspace();
  const [remediation, setRemediation] = useState(initial);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState<Action>();
  const [error, setError] = useState<{ message: string; conflict: boolean }>();
  const [notice, setNotice] = useState("");
  const pending = useRef<AbortController | null>(null);
  const statusNotice = useRef<HTMLParagraphElement>(null);
  const errorSummary = useRef<HTMLDivElement>(null);
  const startable = !remediation && canStartRemediation(approval) && !error?.conflict;
  const resumable = remediation?.status === "claimed" && remediation.permissions.execute && !error?.conflict;

  useEffect(() => {
    const cancel = () => pending.current?.abort();
    const channel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel(sessionChangeChannel) : null;
    channel?.addEventListener("message", cancel);
    window.addEventListener("pagehide", cancel);
    return () => {
      cancel();
      channel?.close();
      window.removeEventListener("pagehide", cancel);
    };
  }, []);
  useEffect(() => { if (error) errorSummary.current?.focus(); }, [error]);
  useEffect(() => { if (notice) statusNotice.current?.focus(); }, [notice]);

  async function run(action: Action) {
    if (pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setBusy(action);
    setError(undefined);
    try {
      const path = action === "start" ? "remediations"
        : action === "reassess" ? `remediations/${remediation!.id}/reassessment` : `remediations/${remediation!.id}`;
      const result = await workspaceRequest<Remediation>(path, {
        method: action === "refresh" ? undefined : "POST", session, signal: request.signal,
        body: action === "start" ? { approval_id: approval.id, binding_sha256: approval.binding_sha256 } : undefined,
      });
      if (!sameRemediationBinding(approval, result)) throw new Error("The response does not match the approved binding.");
      if (request.signal.aborted) return;
      setRemediation(result);
      setConfirming(false);
      setNotice(`Current status: ${remediationStatus[result.status].label}.`);
      if (action === "start") {
        const refreshed = await workspaceRequest<Approval>(`approvals/${approval.id}`, { session, signal: request.signal });
        if (!request.signal.aborted && refreshed.binding_sha256 === approval.binding_sha256) onApprovalChange(refreshed);
      }
    } catch (cause) {
      if (request.signal.aborted) return;
      setConfirming(false);
      setError({ message: handleWorkspaceError(cause), conflict: cause instanceof WorkspaceError && cause.status === 409 });
    } finally {
      pending.current = null;
      if (!request.signal.aborted) setBusy(undefined);
    }
  }

  return <>
    <div className="copilot-status">
      {remediation ? <RemediationBadge remediation={remediation} /> : <Badge className="tone-unknown">Not started</Badge>}
      <Badge className="tone-unknown">Draft pull request disabled</Badge>
    </div>
    {notice && <p ref={statusNotice} tabIndex={-1} role="status">{notice}</p>}
    <p>Lab remediation applies one reviewed template to a local lab fixture, runs its fixed test and requests a
      rescan of the result. It writes no repository and calls no external service.</p>
    {!remediation && <StartState approval={approval} />}
    {remediation && <RemediationDetails remediation={remediation} />}
    <div className="copilot-status">
      {startable && <Button className="primary-button" disabled={Boolean(busy)} onClick={() => setConfirming(true)}>
        Generate lab patch</Button>}
      {resumable && <Button className="primary-button" disabled={Boolean(busy)} onClick={() => void run("start")}>
        {busy === "start" ? "Resuming lab patch" : "Resume lab patch"}</Button>}
      {remediation?.permissions.reassess && <Button className="primary-button" disabled={Boolean(busy)}
        onClick={() => void run("reassess")}>{busy === "reassess" ? "Reassessing" : "Reassess with rescan"}</Button>}
      {remediation?.status === "reassessed" && session.active.role !== "viewer" &&
        <Link href={signingPath("remediation_reassessment", remediation.id)} prefetch={false}>Sign this reassessment</Link>}
      {remediation && remediation.rescan && remediation.status !== "reassessed" &&
        <Button disabled={Boolean(busy)} onClick={() => void run("refresh")}>
          {busy === "refresh" ? "Refreshing status" : "Refresh status"}</Button>}
    </div>
    {error && <div tabIndex={-1} ref={errorSummary} role="alert" className="registry-error">
      <p>{error.message}</p>
      {error.conflict && <p>Nothing further was recorded. Reload the approval and review it again.</p>}
    </div>}
    <ConfirmDialog open={confirming} title="Generate the lab patch?" confirmLabel="Generate lab patch"
      busy={busy === "start"} onConfirm={() => void run("start")} onClose={() => { if (!busy) setConfirming(false); }}>
      <p>This claims approval <code>{approval.binding_sha256}</code> once. Another operator cannot use it afterwards.</p>
      <p>The server checks the approval again, applies the reviewed template to the lab fixture at
        base snapshot <code>{approval.binding.snapshot_id}</code>, runs the fixed test and queues a rescan.</p>
      <p>No repository is written and no pull request is opened.</p>
    </ConfirmDialog>
  </>;
}

function StartState({ approval }: { approval: Approval }) {
  if (canStartRemediation(approval)) {
    return <p>No lab patch exists for this approval yet. Generating it claims the approval.</p>;
  }
  if (approval.status !== "approved") return <p>A lab patch can be generated only from an approved request.</p>;
  if (approval.stale_reasons.length) return <p>The binding is stale, so a lab patch cannot be generated.</p>;
  return <p>This approval was already claimed.</p>;
}

function RemediationBadge({ remediation }: { remediation: Remediation }) {
  const status = remediationStatus[remediation.status];
  return <Badge className={`tone-${status.tone}`}>{status.label}</Badge>;
}

function RemediationDetails({ remediation }: { remediation: Remediation }) {
  const { patch, check, rescan, reassessment } = remediation;
  return <>
    <dl className="evidence-details">
      <div><dt>Template</dt><dd><code>{remediation.template.id}</code> · {remediation.template.version}</dd></div>
      <div><dt>Lab fixture</dt><dd><code>{remediation.template.fixture}</code></dd></div>
      <div><dt>Base snapshot</dt><dd><code>{remediation.base_snapshot}</code></dd></div>
      <div><dt>Requested</dt><dd><time dateTime={remediation.requested_at}>{utcLabel(remediation.requested_at)}</time></dd></div>
    </dl>
    {remediation.denial && <p role="note">{remediationDenials[remediation.denial]}</p>}
    {patch && <>
      <h3>Patch</h3>
      <dl className="evidence-details">
        <div><dt>Result snapshot</dt><dd><code>{patch.result_snapshot}</code></dd></div>
        <div><dt>Patch hash</dt><dd><code>{patch.patch_sha256}</code></dd></div>
        <div><dt>Changed files</dt><dd>{patch.changed_paths.map((path) => <code key={path}>{path}</code>)}</dd></div>
      </dl>
      <div className="remediation-diff" role="region" aria-label="Patch diff" tabIndex={0}>
        <pre>{diffLines(patch.content).map(({ line, kind }, index) =>
          <span key={index} className={`diff-${kind}`}>{line || " "}{"\n"}</span>)}</pre>
      </div>
    </>}
    {check && <>
      <h3>Fixed test</h3>
      <p><code>{check.test_id}</code> · <Badge className={check.status === "passed" ? "tone-success" : "tone-critical"}>
        {check.status === "passed" ? "Passed" : "Failed"}</Badge>
        {check.status === "failed" && <> · <code>{check.code}</code></>}</p>
      {check.status === "failed" && <p>The fixed test failed, so no rescan was requested.</p>}
    </>}
    {rescan && <>
      <h3>Rescan</h3>
      <dl className="evidence-details">
        <div><dt>Status</dt><dd>{scanLabels[rescan.status]}{rescan.failure_code && <> · <code>{rescan.failure_code}</code></>}</dd></div>
        <div><dt>Scan</dt><dd><Link href={`/scans/${rescan.scan_id}`} prefetch={false}><code>{rescan.scan_id}</code></Link></dd></div>
      </dl>
    </>}
    {reassessment && <>
      <h3>Reassessment</h3>
      <ul className="copilot-list" aria-label="CBOM changes">
        <li>{reassessment.not_observed} no longer observed</li>
        <li>{reassessment.added} added</li>
        <li>{reassessment.modified} modified</li>
      </ul>
      <p>Coverage: {reassessment.coverage_assessment === "regressed" ? "Regressed" : "Not verified as equivalent"}</p>
      {reassessment.coverage_reasons.length > 0 && <ul className="copilot-list" aria-label="Coverage reasons">
        {reassessment.coverage_reasons.map((reason) => <li key={reason}>{coverageReasons[reason] ?? reason}</li>)}
      </ul>}
      <p><Link href={`/cbom/${reassessment.to_version_id}`} prefetch={false}>Open the rescan CBOM</Link> to compare it
        with the base version <code>{reassessment.from_version_id}</code>.</p>
    </>}
  </>;
}
