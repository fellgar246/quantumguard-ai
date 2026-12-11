import { actorLabel, type Approval } from "../../src/approvals";
import { utcLabel } from "../../src/scans";
import { Card } from "../ui/primitives";

type Entry = { key: string; label: string; at: string; actor?: string; reason?: string };

/** Show each recorded fact in time order. Expiry is derived from the bound deadline. */
export function ApprovalTimeline({ approval, self }: { approval: Approval; self: string }) {
  const entries: Entry[] = [{
    key: "requested", label: "Approval requested", at: approval.requested_at,
    actor: approval.requested_by, reason: approval.reason,
  }];
  if (approval.decision) entries.push({
    key: "decision", label: approval.decision.outcome === "approved" ? "Approved" : "Rejected",
    at: approval.decision.decided_at, actor: approval.decision.reviewer_id, reason: approval.decision.reason,
  });
  if (approval.claim) entries.push({
    key: "claim", label: "Claimed for remediation", at: approval.claim.claimed_at, actor: approval.claim.claimed_by,
  });
  if (approval.revocation) entries.push({
    key: "revocation", label: "Revoked", at: approval.revocation.revoked_at,
    actor: approval.revocation.revoked_by, reason: approval.revocation.reason,
  });
  if (approval.status === "expired") entries.push({ key: "expiry", label: "Expired", at: approval.expires_at });
  entries.sort((left, right) => left.at.localeCompare(right.at));

  return <Card className="registry-card">
    <h2 id="approval-timeline" tabIndex={-1}>Timeline</h2>
    <ol className="copilot-list approval-timeline">
      {entries.map((entry) => <li key={entry.key}>
        <h3>{entry.label}</h3>
        <p><time dateTime={entry.at}>{utcLabel(entry.at)}</time>
          {entry.actor && <> · {actorLabel(entry.actor, self) === "You" ? "You" : <code>{entry.actor}</code>}</>}</p>
        {entry.reason && <p className="copilot-text">{entry.reason}</p>}
      </li>)}
    </ol>
  </Card>;
}
