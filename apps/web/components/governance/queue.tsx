"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import {
  actorLabel, type ApprovalFilter, approvalFilters, approvalPath, approvalStatus, type ApprovalSummary,
} from "../../src/approvals";
import { utcLabel } from "../../src/scans";
import { PageHeading } from "../layout/page-heading";
import { Badge, Button, Select } from "../ui/primitives";
import { RecordState, RegistryCard, usePagedRecord } from "../workspace/records";
import { useWorkspace } from "../workspace/session";

export function ApprovalStatusBadge({ status }: { status: keyof typeof approvalStatus }) {
  const { label, tone } = approvalStatus[status];
  return <Badge className={`tone-${tone}`}>{label}</Badge>;
}

type QueueView = { initialStatus: ApprovalFilter; focusApproval: string };

export function ApprovalQueue(props: QueueView) {
  const session = useWorkspace();
  if (session.active.role === "viewer") {
    return <div className="scan-stack copilot-stack">
      <PageHeading title="Approvals" description={session.active.name} />
      <p role="alert">Approval access requires an administrator or analyst.</p>
    </div>;
  }
  return <QueueContent {...props} />;
}

function QueueContent({ initialStatus, focusApproval }: QueueView) {
  const session = useWorkspace();
  const [status, setStatus] = useState<ApprovalFilter>(initialStatus);
  const [revision, setRevision] = useState(0);
  const heading = useRef<HTMLHeadingElement>(null);
  const restored = useRef(false);
  const queue = usePagedRecord<ApprovalSummary>(status ? `approvals?status=${status}` : "approvals", revision,
    { label: "Approval pages" });
  const rows = queue.result?.value?.items;

  useEffect(() => {
    const query = new URLSearchParams(status ? { status } : {});
    const target = `/approvals${query.size ? `?${query}` : ""}`;
    if (`${window.location.pathname}${window.location.search}` !== target) window.history.replaceState(window.history.state, "", target);
  }, [status]);
  useEffect(() => {
    if (!restored.current && rows && !rows.some((item) => item.id === focusApproval)) {
      heading.current?.focus();
      restored.current = true;
    }
  }, [focusApproval, rows]);

  return <div className="scan-stack copilot-stack">
    <PageHeading title="Approvals" description={session.active.name} headingRef={heading} />
    <RegistryCard title="Approval queue">
        <p>Administrators review requests they did not submit. An approval records a decision only and never starts remediation.</p>
        <div className="scan-filters">
          <label>Status<Select value={status} onChange={(event) => {
            queue.reset();
            setStatus(approvalFilters.find((item) => item === event.target.value) ?? "");
          }}>
            {approvalFilters.map((item) => <option key={item || "all"} value={item}>
              {item ? approvalStatus[item].label : "All statuses"}
            </option>)}
          </Select></label>
          <Button onClick={() => setRevision((value) => value + 1)}>Refresh approvals</Button>
        </div>
        {!rows ? <RecordState result={queue.result} loading="Loading approvals." /> : rows.length ? <>
          <div className="table-scroll" role="region" aria-label="Approval queue" tabIndex={0}>
            <table className="data-table"><thead><tr>
              <th scope="col">Request</th><th scope="col">Plan revision</th><th scope="col">Status</th>
              <th scope="col">Requested by</th><th scope="col">Requested</th><th scope="col">Expires</th>
            </tr></thead>
              <tbody>{rows.map((item) => <tr key={item.id}>
                <td><Link href={`${approvalPath(item.id)}${status ? `?from=${status}` : ""}`} prefetch={false}
                  ref={item.id === focusApproval ? (node) => {
                    if (node && !restored.current) { node.focus(); restored.current = true; }
                  } : undefined}>Review approval {item.id.slice(0, 8)}</Link></td>
                <td><code>{item.plan_id.slice(0, 8)}</code> · Revision {item.revision}</td>
                <td><span className="copilot-status">
                  <ApprovalStatusBadge status={item.status} />
                  {item.stale_reasons.length > 0 && <Badge className="tone-high">Stale</Badge>}
                </span></td>
                <td>{actorLabel(item.requested_by, session.user_id) === "You" ? "You" : <code>{item.requested_by.slice(0, 8)}</code>}</td>
                <td><time dateTime={item.requested_at}>{utcLabel(item.requested_at)}</time></td>
                <td><time dateTime={item.expires_at}>{utcLabel(item.expires_at)}</time></td>
              </tr>)}</tbody>
            </table>
          </div>
        </> : <p role="status">No approval requests match this filter.</p>}
        {queue.controls}
    </RegistryCard>
  </div>;
}
