"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import {
  actorLabel, type Approval, type ApprovalFilter, denialLabels, sameBinding, staleLabels,
} from "../../src/approvals";
import { utcLabel } from "../../src/scans";
import { sessionChangeChannel, WorkspaceError, workspaceRequest } from "../../src/workspace";
import { PlanAnchor, PlanContents, ValidationResults } from "../copilot/contents";
import { PageHeading } from "../layout/page-heading";
import { Badge, Button, Card } from "../ui/primitives";
import { RecordState, RegistryCard, useRecord } from "../workspace/records";
import { handleWorkspaceError, useWorkspace } from "../workspace/session";
import { ConfirmDialog } from "./confirm-dialog";
import { ApprovalStatusBadge } from "./queue";
import { ApprovalTimeline } from "./timeline";

type Action = "approved" | "rejected" | "revoke";
const actionCopy = {
  approved: { title: "Approve this exact revision?", confirm: "Approve revision", destructive: false },
  rejected: { title: "Reject this request?", confirm: "Reject request", destructive: true },
  revoke: { title: "Revoke this approval?", confirm: "Revoke approval", destructive: true },
} satisfies Record<Action, { title: string; confirm: string; destructive: boolean }>;

export function ApprovalDetail({ id, from }: { id: string; from: ApprovalFilter }) {
  const session = useWorkspace();
  const heading = useRef<HTMLHeadingElement>(null);
  const [revision, setRevision] = useState(0);
  const allowed = session.active.role !== "viewer";
  const result = useRecord<Approval>(allowed ? `approvals/${id}` : null, revision);
  useEffect(() => { heading.current?.focus(); }, []);
  const back = new URLSearchParams({ ...(from ? { status: from } : {}), focus: id });

  return <div className="scan-stack copilot-stack">
    <Link href={`/approvals?${back}`} prefetch={false}>Back to approvals</Link>
    <PageHeading title="Approval review" description={session.active.name} headingRef={heading} />
    {!allowed ? <p role="alert">Approval access requires an administrator or analyst.</p> :
      result?.value ? <ApprovalReview key={`${result.value.binding_sha256}:${result.value.checked_at}`} initial={result.value}
        reload={() => setRevision((value) => value + 1)} /> :
        <RecordState result={result} loading="Loading approval review." />}
  </div>;
}

function ApprovalReview({ initial, reload }: { initial: Approval; reload: () => void }) {
  const session = useWorkspace();
  const [approval, setApproval] = useState(initial);
  const [reason, setReason] = useState("");
  const [action, setAction] = useState<Action>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ message: string; kind: "reason" | "server" | "conflict" }>();
  const [notice, setNotice] = useState("");
  const pending = useRef<AbortController | null>(null);
  const statusHeading = useRef<HTMLHeadingElement>(null);
  const errorSummary = useRef<HTMLDivElement>(null);
  const reasonField = useRef<HTMLTextAreaElement>(null);
  const plan = approval.plan;
  const binding = approval.binding;
  const hashMatches = plan.plan_hash === binding.plan_hash && plan.revision === binding.revision;
  const blocked = error?.kind === "conflict" || !hashMatches;
  const decisionOpen = approval.status === "pending" && approval.permissions.decide && !blocked;
  const revokeOpen = approval.permissions.revoke && !blocked;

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
  useEffect(() => {
    if (error?.kind === "reason") reasonField.current?.focus();
    else if (error) errorSummary.current?.focus();
  }, [error]);
  useEffect(() => { if (notice) statusHeading.current?.focus(); }, [notice]);

  function choose(next: Action) {
    setError(undefined);
    if (!reason.trim()) {
      setError({ message: "Enter a reason before recording this decision.", kind: "reason" });
      return;
    }
    setAction(next);
  }

  async function submit() {
    if (!action || pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    try {
      const body = action === "revoke"
        ? { reason: reason.trim(), binding_sha256: approval.binding_sha256 }
        : { outcome: action, reason: reason.trim(), binding_sha256: approval.binding_sha256 };
      const result = await workspaceRequest<Approval>(
        `approvals/${approval.id}/${action === "revoke" ? "revoke" : "decision"}`,
        { method: "POST", session, body, signal: request.signal },
      );
      if (!sameBinding(approval, result)) throw new Error("The response does not match the reviewed binding.");
      if (request.signal.aborted) return;
      setApproval(result);
      setReason("");
      setAction(undefined);
      setNotice(`Recorded: ${result.status === "revoked" ? "revoked" : result.decision?.outcome ?? result.status}.`);
    } catch (cause) {
      if (request.signal.aborted) return;
      setAction(undefined);
      const conflict = cause instanceof WorkspaceError && cause.status === 409;
      setError({ message: handleWorkspaceError(cause), kind: conflict ? "conflict" : "server" });
    } finally {
      pending.current = null;
      if (!request.signal.aborted) setBusy(false);
    }
  }

  const copy = action ? actionCopy[action] : undefined;
  return <>
    <Card className="registry-card">
      <h2 ref={statusHeading} tabIndex={-1}>Status</h2>
      <div className="copilot-status">
        <ApprovalStatusBadge status={approval.status} />
        {approval.stale_reasons.length > 0 && <Badge className="tone-high">Stale</Badge>}
        {plan.provider.name === "mock" && <Badge className="tone-simulation">Mock provider</Badge>}
      </div>
      {notice && <p role="status">{notice}</p>}
      {approval.stale_reasons.length > 0 && <div role="alert">
        <p>This binding no longer matches current facts. It cannot be approved or claimed.</p>
        <ul className="copilot-list">{approval.stale_reasons.map((item) => <li key={item}>{staleLabels[item]}</li>)}</ul>
      </div>}
      {!hashMatches && <p role="alert" className="registry-error">The displayed revision does not match the approval binding.</p>}
      <dl className="evidence-details">
        <div><dt>Expires</dt><dd><time dateTime={approval.expires_at}>{utcLabel(approval.expires_at)}</time></dd></div>
        <div><dt>Checked</dt><dd><time dateTime={approval.checked_at}>{utcLabel(approval.checked_at)}</time></dd></div>
        <div><dt>Requested by</dt><dd>{actorLabel(approval.requested_by, session.user_id) === "You" ? "You" : <code>{approval.requested_by}</code>}</dd></div>
      </dl>
      <p>Approval records a decision only. It does not start remediation, write to a repository or call an external service.</p>
    </Card>

    <RegistryCard title="Bound revision">
      <dl className="evidence-details">
        <div><dt>Plan ID</dt><dd><code>{binding.plan_id}</code></dd></div>
        <div><dt>Revision</dt><dd>{binding.revision}</dd></div>
        <div><dt>Plan hash</dt><dd><code>{binding.plan_hash}</code></dd></div>
        <div><dt>Binding hash</dt><dd><code>{approval.binding_sha256}</code></dd></div>
        <div><dt>Base snapshot</dt><dd><code>{binding.snapshot_id}</code></dd></div>
        <div><dt>Application</dt><dd><code>{binding.application_id}</code></dd></div>
        {binding.repository_id && <div><dt>Repository</dt><dd><code>{binding.repository_id}</code></dd></div>}
        <div><dt>Source run</dt><dd><code>{binding.source_run_id}</code></dd></div>
        <div><dt>Policy</dt><dd>{binding.policy_version} · <code>{binding.policy_sha256}</code></dd></div>
        <div><dt>Validation inputs</dt><dd><code>{binding.validation_sha256}</code></dd></div>
      </dl>
      <h3>Target scope</h3>
      <ul className="copilot-list" aria-label="Target scope">
        {binding.targets.map((target) => <li key={`${target.kind}:${target.id}:${target.version}`}>
          <code>{target.id}</code> · {target.kind} · {target.version}
        </li>)}
      </ul>
    </RegistryCard>

    <RegistryCard title="Decision">
      <DecisionState approval={approval} />
      {(decisionOpen || revokeOpen) && <div className="workspace-form">
        <label>Reason<textarea ref={reasonField} className="field approval-reason" value={reason} maxLength={1000}
          required rows={3} disabled={busy}
          aria-invalid={error?.kind === "reason"}
          aria-describedby={error?.kind === "reason" ? "approval-reason-error approval-reason-help" : "approval-reason-help"}
          onChange={(event) => { setReason(event.target.value); if (error?.kind === "reason") setError(undefined); }} /></label>
        {error?.kind === "reason" && <p id="approval-reason-error" className="registry-error" role="alert">{error.message}</p>}
        <p id="approval-reason-help">Your reason is recorded with your identity and time and cannot be edited.</p>
        <div className="copilot-status">
          {decisionOpen && <>
            <Button className="primary-button" onClick={() => choose("approved")} disabled={busy}>Approve</Button>
            <Button className="destructive-button" onClick={() => choose("rejected")} disabled={busy}>Reject</Button>
          </>}
          {revokeOpen && <Button className="destructive-button" onClick={() => choose("revoke")} disabled={busy}>
            {approval.status === "pending" ? "Withdraw request" : "Revoke approval"}
          </Button>}
        </div>
      </div>}
      {error && error.kind !== "reason" && <div tabIndex={-1} ref={errorSummary} role="alert" className="registry-error">
        <p>{error.message}</p>
        {error.kind === "conflict" && <><p>Nothing was recorded. Reload the approval and review it again.</p>
          <Button onClick={reload}>Reload approval</Button></>}
      </div>}
    </RegistryCard>

    <ApprovalTimeline approval={approval} self={session.user_id} />

    <nav className="section-links" aria-label="Evidence sections">
      <PlanAnchor target="plan-validation">Validation</PlanAnchor>
      <PlanAnchor target="plan-steps">Steps</PlanAnchor>
      <PlanAnchor target="plan-citations">Citations</PlanAnchor>
      <PlanAnchor target="plan-tests">Tests</PlanAnchor>
      <PlanAnchor target="plan-rollback">Rollback</PlanAnchor>
      <PlanAnchor target="approval-patch">Patch preview</PlanAnchor>
    </nav>
    <RegistryCard title="Plan summary">
      <p className="copilot-text">{plan.summary}</p>
    </RegistryCard>
    <ValidationResults receipt={plan.latest_validation} headingRef={null} />
    <PlanContents plan={plan} />
    <Card className="registry-card">
      <h2 id="approval-patch" tabIndex={-1}>Patch preview</h2>
      <div className="copilot-status"><Badge className="tone-unknown">Unavailable</Badge></div>
      <p>A patch is produced only by a separately authorized remediation in the lab. That capability is not enabled, so this review covers the plan, its evidence, tests and rollback.</p>
    </Card>

    <ConfirmDialog open={Boolean(action)} title={copy?.title ?? ""} confirmLabel={copy?.confirm ?? ""}
      destructive={copy?.destructive} busy={busy} onConfirm={() => void submit()}
      onClose={() => { if (!busy) setAction(undefined); }}>
      <p>Revision {binding.revision} · <code>{binding.plan_hash}</code></p>
      <p>Binding <code>{approval.binding_sha256}</code></p>
      <p className="copilot-text">Reason: {reason.trim()}</p>
      {action === "approved" && <p>Approval expires <time dateTime={approval.expires_at}>{utcLabel(approval.expires_at)}</time> and has no external effect.</p>}
    </ConfirmDialog>
  </>;
}

function DecisionState({ approval }: { approval: Approval }) {
  const denial = approval.permissions.decide_denial;
  if (approval.decision) {
    return <p>{approval.decision.outcome === "approved" ? "Approved" : "Rejected"} by an independent reviewer
      on <time dateTime={approval.decision.decided_at}>{utcLabel(approval.decision.decided_at)}</time>.</p>;
  }
  if (approval.status !== "pending") return <p>This request closed without a decision.</p>;
  if (denial) return <p role="note">{denialLabels[denial]}</p>;
  return <p>Review the bound revision, validation checks, citations, tests and rollback before deciding.</p>;
}
