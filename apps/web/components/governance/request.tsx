"use client";

import { useRouter } from "next/navigation";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { type Approval, approvalPath } from "../../src/approvals";
import type { MigrationPlan } from "../../src/migration-plans";
import { workspaceRequest } from "../../src/workspace";
import { Button, Select } from "../ui/primitives";
import { RegistryCard } from "../workspace/records";
import { handleWorkspaceError, useWorkspace } from "../workspace/session";

const windows = [[24, "24 hours"], [8, "8 hours"], [72, "72 hours"], [1, "1 hour"]] as const;

/** Ask an independent administrator to approve the exact revision shown on this page. */
export function RequestApproval({ plan }: { plan: MigrationPlan }) {
  const session = useWorkspace();
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef<AbortController | null>(null);
  const summary = useRef<HTMLParagraphElement>(null);
  useEffect(() => () => pending.current?.abort(), []);
  useEffect(() => { if (error) summary.current?.focus(); }, [error]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current) return;
    const data = new FormData(event.currentTarget);
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    setError("");
    try {
      const approval = await workspaceRequest<Approval>(`migration-plans/${plan.id}/approval-requests`, {
        method: "POST", session, signal: request.signal,
        body: {
          revision: plan.revision, plan_hash: plan.plan_hash,
          reason: String(data.get("reason") ?? "").trim(), expires_in_hours: Number(data.get("expires_in_hours")),
        },
      });
      if (approval.binding.plan_hash !== plan.plan_hash || approval.binding.revision !== plan.revision) {
        throw new Error("The approval does not match this revision.");
      }
      if (!request.signal.aborted) router.push(approvalPath(approval.id));
    } catch (cause) {
      if (!request.signal.aborted) {
        setError(handleWorkspaceError(cause));
        setBusy(false);
      }
    } finally {
      pending.current = null;
    }
  }

  return <RegistryCard title="Request approval">
    <p>An administrator other than you reviews this exact revision. Approval has no external effect.</p>
    <form className="workspace-form" onSubmit={submit}>
      <label>Reason for review<textarea name="reason" className="field approval-reason" rows={3} maxLength={1000}
        required disabled={busy} /></label>
      <label>Approval window<Select name="expires_in_hours" defaultValue="24" disabled={busy}>
        {windows.map(([hours, label]) => <option key={hours} value={hours}>{label}</option>)}
      </Select></label>
      {error && <p tabIndex={-1} ref={summary} className="registry-error" role="alert">{error}</p>}
      <Button className="primary-button" type="submit" disabled={busy}>
        {busy ? "Requesting…" : `Request approval of revision ${plan.revision}`}
      </Button>
    </form>
  </RegistryCard>;
}
