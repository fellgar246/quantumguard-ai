"use client";

import { useState } from "react";
import {
  type AuditEventPage,
  type AuditOutcome,
} from "../../src/audit";
import { scanIdPattern, utcLabel } from "../../src/scans";
import { PageHeading } from "../layout/page-heading";
import { Badge, Button, Card } from "../ui/primitives";
import { RecordState, useRecord } from "../workspace/records";
import { UsageSummary } from "./usage-summary";

export function AuditEventTimeline({
  initialOutcome,
  initialCorrelation,
}: {
  initialOutcome: AuditOutcome | "";
  initialCorrelation: string;
}) {
  const [outcome, setOutcome] = useState<AuditOutcome | "">(initialOutcome);
  const [correlation, setCorrelation] = useState(initialCorrelation);
  const [cursor, setCursor] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const [refreshTick, setRefreshTick] = useState(0);

  const params = new URLSearchParams({ limit: "25" });
  if (outcome) params.set("outcome", outcome);
  if (correlation && scanIdPattern.test(correlation)) {
    params.set("correlation_id", correlation);
  }
  if (cursor) params.set("cursor", cursor);

  const result = useRecord<AuditEventPage>(`audit-events?${params.toString()}`, refreshTick);
  const page = result?.value;

  return (
    <div className="page-stack">
      <PageHeading
        title="Audit & usage"
        description="Inspect tenant-scoped append-only UTC audit events, correlation chains, retention policy and estimated vs. simulated provider usage."
        actions={
          <Button onClick={() => setRefreshTick((value) => value + 1)}>
            Refresh
          </Button>
        }
      />

      <UsageSummary refreshTick={refreshTick} />

      <Card className="registry-card" aria-labelledby="audit-timeline-heading">
        <h2 id="audit-timeline-heading">Audit event timeline</h2>

        <div className="filter-bar">
          <label htmlFor="audit-outcome-filter">Outcome</label>
          <select
            id="audit-outcome-filter"
            value={outcome}
            onChange={(event) => {
              setOutcome(event.target.value as AuditOutcome | "");
              setCursor("");
              setHistory([]);
            }}
          >
            <option value="">All outcomes</option>
            <option value="success">Success</option>
            <option value="denied">Denied</option>
          </select>

          <label htmlFor="audit-correlation-filter">Correlation ID</label>
          <input
            id="audit-correlation-filter"
            type="text"
            value={correlation}
            placeholder="UUID to trace chain"
            onChange={(event) => {
              setCorrelation(event.target.value.trim());
              setCursor("");
              setHistory([]);
            }}
          />
          {correlation ? (
            <Button
              onClick={() => {
                setCorrelation("");
                setCursor("");
                setHistory([]);
              }}
            >
              Clear trace
            </Button>
          ) : null}
        </div>

        {!page ? (
          <RecordState result={result} loading="Loading audit events." />
        ) : page.items.length === 0 ? (
          <p className="empty-state">No audit events match the current workspace filter.</p>
        ) : (
          <>
            <p className="muted">Audit retention: {page.audit_retention_days} days (append-only UTC).</p>
            <div className="table-scroll" role="region" aria-label="Audit events table" tabIndex={0}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">UTC timestamp</th>
                    <th scope="col">Event</th>
                    <th scope="col">Outcome</th>
                    <th scope="col">Correlation ID</th>
                    <th scope="col">Actor / resource</th>
                  </tr>
                </thead>
                <tbody>
                  {page.items.map((item) => (
                    <tr key={item.id}>
                      <td><time dateTime={item.occurred_at}>{utcLabel(item.occurred_at)}</time></td>
                      <td><code>{item.event_type}</code></td>
                      <td>
                        <Badge className={item.outcome === "success" ? "tone-success" : "tone-critical"}>
                          {item.outcome === "success" ? "Success" : "Denied"}
                        </Badge>
                      </td>
                      <td>
                        <Button
                          onClick={() => {
                            setCorrelation(item.correlation_id);
                            setCursor("");
                            setHistory([]);
                          }}
                        >
                          <code>{item.correlation_id.slice(0, 8)}…</code>
                        </Button>
                      </td>
                      <td className="muted">
                        Actor: <code>{item.actor_id ?? "system"}</code>
                        {item.resource_id ? <>{" · "}Resource: <code>{item.resource_id}</code></> : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <nav className="pagination" aria-label="Audit events pagination">
              <span>{page.items.length} event{page.items.length === 1 ? "" : "s"} shown</span>
              <div>
                <Button
                  disabled={history.length === 0}
                  onClick={() => {
                    const prev = history[history.length - 1] ?? "";
                    setHistory((items) => items.slice(0, -1));
                    setCursor(prev);
                  }}
                >
                  Previous
                </Button>
                <Button
                  disabled={!page.next_cursor}
                  onClick={() => {
                    if (!page.next_cursor) return;
                    setHistory((items) => [...items, cursor]);
                    setCursor(page.next_cursor);
                  }}
                >
                  Next
                </Button>
              </div>
            </nav>
          </>
        )}
      </Card>
    </div>
  );
}
