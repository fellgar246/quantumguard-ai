"use client";

import {
  formatMicroUsd,
  usageKindPresentation,
  type UsageSummaryView,
} from "../../src/audit";
import { utcLabel } from "../../src/scans";
import { Badge, Card } from "../ui/primitives";
import { RecordState, useRecord } from "../workspace/records";

export function UsageSummary({ refreshTick }: { refreshTick: number }) {
  const result = useRecord<UsageSummaryView>("usage-summary", refreshTick);
  const summary = result?.value;

  return (
    <Card className="registry-card" aria-labelledby="usage-summary-heading">
      <h2 id="usage-summary-heading">Provider usage, cost caps &amp; retention</h2>
      {!summary ? (
        <RecordState result={result} loading="Loading usage summary." />
      ) : (
        <>
          <p className="muted">
            UTC window: <time dateTime={summary.window_start}>{utcLabel(summary.window_start)}</time>
            {" – "}
            <time dateTime={summary.window_end}>{utcLabel(summary.window_end)}</time>
          </p>

          <dl className="metadata-grid">
            <div>
              <dt>Quota policy</dt>
              <dd>
                <Badge className={summary.policy.status === "configured" ? "tone-success" : "tone-unknown"}>
                  {summary.policy.status === "configured" ? "Configured" : "Unavailable"}
                </Badge>
              </dd>
            </div>
            <div>
              <dt>Monthly cost cap</dt>
              <dd>{formatMicroUsd(summary.policy.monthly_cost_microusd)}</dd>
            </div>
            <div>
              <dt>Daily call / token cap</dt>
              <dd>
                {summary.policy.daily_calls != null && summary.policy.daily_tokens != null
                  ? `${summary.policy.daily_calls} calls · ${summary.policy.daily_tokens} tokens`
                  : "Unknown"}
              </dd>
            </div>
            <div>
              <dt>Retention (evidence / audit / artifacts)</dt>
              <dd>
                {summary.retention.evidence_retention_days}d / {summary.retention.audit_retention_days}d / {summary.retention.artifact_retention_days}d
              </dd>
            </div>
          </dl>

          {summary.buckets.length === 0 ? (
            <p className="empty-state">No provider invocations recorded in the current UTC month.</p>
          ) : (
            <div className="table-scroll" role="region" aria-label="Provider usage summary table" tabIndex={0}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Provider</th>
                    <th scope="col">Mode / accounting</th>
                    <th scope="col">Calls</th>
                    <th scope="col">Input / output tokens</th>
                    <th scope="col">Reserved cap</th>
                    <th scope="col">Estimated cost</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.buckets.map((bucket) => {
                    const kind = usageKindPresentation(bucket.usage_kind);
                    return (
                      <tr key={`${bucket.provider}-${bucket.usage_kind}`}>
                        <td><code>{bucket.provider}</code></td>
                        <td><Badge className={`tone-${kind.tone}`}>{kind.label}</Badge></td>
                        <td>{bucket.invocations}</td>
                        <td>
                          {bucket.input_tokens != null && bucket.output_tokens != null
                            ? `${bucket.input_tokens} / ${bucket.output_tokens}`
                            : "Unknown"}
                        </td>
                        <td>{formatMicroUsd(bucket.reserved_cost_microusd)}</td>
                        <td>{formatMicroUsd(bucket.estimated_cost_microusd)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </Card>
  );
}
