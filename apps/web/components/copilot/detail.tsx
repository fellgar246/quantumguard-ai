"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { type MigrationPlan, planPath, type PlanReference, type ValidationReceipt } from "../../src/migration-plans";
import { utcLabel } from "../../src/scans";
import { sessionChangeChannel, workspaceRequest } from "../../src/workspace";
import { PageHeading } from "../layout/page-heading";
import { Button } from "../ui/primitives";
import { RecordState, RegistryCard, useRecord } from "../workspace/records";
import { handleWorkspaceError, useWorkspace } from "../workspace/session";
import { RequestApproval } from "../governance/request";
import { PlanAnchor, PlanContents, PlanStatus, ValidationResults } from "./contents";

export function PlanDetail({ id, revision }: { id: string; revision?: number }) {
  const session = useWorkspace();
  const heading = useRef<HTMLHeadingElement>(null);
  const allowed = session.active.role !== "viewer";
  const result = useRecord<MigrationPlan>(
    allowed ? `migration-plans/${id}${revision === undefined ? "" : `?revision=${revision}`}` : null,
    0,
  );
  useEffect(() => { heading.current?.focus(); }, []);

  return <div className="scan-stack copilot-stack">
    <Link href="/copilot" prefetch={false}>Open another plan</Link>
    <PageHeading title="Migration plan" description={session.active.name} headingRef={heading} />
    {!allowed ? <p role="alert">Migration plan access requires an administrator or analyst.</p> :
      result?.value ? <PlanReview key={result.value.plan_hash} plan={result.value} historical={revision !== undefined} /> :
        <RecordState result={result} loading="Loading migration plan." />}
  </div>;
}

function PlanReview({ plan, historical }: { plan: MigrationPlan; historical: boolean }) {
  const session = useWorkspace();
  const router = useRouter();
  const [receipt, setReceipt] = useState<ValidationReceipt>();
  const [busy, setBusy] = useState<"validate" | "repair">();
  const [error, setError] = useState("");
  const pending = useRef<AbortController | null>(null);
  const resultHeading = useRef<HTMLHeadingElement>(null);
  const recorded = receipt ?? plan.latest_validation;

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
  useEffect(() => { if (receipt) resultHeading.current?.focus(); }, [receipt]);

  async function runAction(action: "validate" | "repair") {
    if (pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setBusy(action);
    setError("");
    try {
      const options = {
        method: "POST" as const, session, signal: request.signal,
        body: { revision: plan.revision, plan_hash: plan.plan_hash },
      };
      if (action === "repair") {
        const result = await workspaceRequest<PlanReference>(`migration-plans/${plan.id}/repair`, options);
        if (!request.signal.aborted) router.push(planPath(result.id, result.revision));
        return;
      }
      const result = await workspaceRequest<ValidationReceipt>(`migration-plans/${plan.id}/validate`, options);
      if (result.revision !== plan.revision || result.report.plan_hash !== plan.plan_hash) {
        throw new Error("Validation response does not match the selected revision.");
      }
      if (!request.signal.aborted) setReceipt(result);
    } catch (cause) {
      if (!request.signal.aborted) setError(handleWorkspaceError(cause));
    } finally {
      pending.current = null;
      if (!request.signal.aborted) setBusy(undefined);
    }
  }

  return <>
    {(plan.revision > 1 || historical) && <nav className="section-links" aria-label="Plan revisions">
      {plan.revision > 1 && <Link href={planPath(plan.id, plan.revision - 1)} prefetch={false}>Previous revision</Link>}
      {historical && <Link href={planPath(plan.id)} prefetch={false}>Latest revision</Link>}
    </nav>}
    <RegistryCard title={`Revision ${plan.revision}`}>
      <div className="copilot-status">
        <PlanStatus status={recorded?.report.status ?? plan.status} />
        {plan.provider.name === "mock" && <span>Mock provider</span>}
      </div>
      <p className="copilot-text">{plan.summary}</p>
      <dl className="evidence-details">
        <div><dt>Plan ID</dt><dd><code>{plan.id}</code></dd></div>
        <div><dt>Plan hash</dt><dd><code>{plan.plan_hash}</code></dd></div>
        <div><dt>Application</dt><dd><Link href={`/applications/${plan.application_id}`} prefetch={false}>{plan.application_id}</Link></dd></div>
        {plan.repository_id && <div><dt>Repository</dt><dd><code>{plan.repository_id}</code></dd></div>}
        <div><dt>Snapshot</dt><dd><code>{plan.snapshot_id}</code></dd></div>
        <div><dt>Source run</dt><dd><code>{plan.source_run_id}</code></dd></div>
        <div><dt>Created</dt><dd><time dateTime={plan.created_at}>{utcLabel(plan.created_at)}</time></dd></div>
        <div><dt>Model</dt><dd><code>{plan.provider.model_id}</code></dd></div>
        <div><dt>Policy version</dt><dd>{plan.policy_version}</dd></div>
      </dl>
      <div className="copilot-status">
        <Button className="primary-button" onClick={() => void runAction("validate")} disabled={Boolean(busy)}>
          {busy === "validate" ? "Validating…" : "Validate plan"}
        </Button>
        {recorded && recorded.report.status !== "validated" && <Button onClick={() => void runAction("repair")} disabled={Boolean(busy)}>
          {busy === "repair" ? "Repairing…" : "Repair revision"}
        </Button>}
        {busy && <span role="status">{busy === "repair" ? "Preparing a new revision." : `Checking revision ${plan.revision}.`}</span>}
      </div>
      {error && <p className="registry-error" role="alert">{error}</p>}
    </RegistryCard>
    {!historical && recorded?.report.status === "validated" && recorded.report.plan_hash === plan.plan_hash &&
      <RequestApproval plan={plan} />}
    <nav className="section-links" aria-label="Plan sections">
      <PlanAnchor target="plan-validation">Validation</PlanAnchor>
      <PlanAnchor target="plan-steps">Steps</PlanAnchor>
      <PlanAnchor target="plan-citations">Citations</PlanAnchor>
      <PlanAnchor target="plan-tests">Tests</PlanAnchor>
      <PlanAnchor target="plan-rollback">Rollback</PlanAnchor>
    </nav>
    <ValidationResults receipt={recorded} headingRef={resultHeading} />
    <PlanContents plan={plan} />
  </>;
}
