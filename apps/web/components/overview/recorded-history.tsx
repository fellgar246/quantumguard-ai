"use client";

import { CartesianGrid, Line, LineChart, ResponsiveContainer, XAxis, YAxis } from "recharts";
import type { ReactNode } from "react";
import { comparisonLabels, formatPoints, type HistoryEntry, readinessHistoryChart, scoreLabel } from "../../src/dashboard";
import { utcLabel } from "../../src/scans";
import { Card } from "../ui/primitives";

function comparisonText(comparison: HistoryEntry["comparison"]) {
  if (!comparison) return "First assessment";
  if (comparison.status === "incompatible") {
    return comparison.reasons.map((reason) => comparisonLabels[reason]).join(" · ") || "Comparison unavailable";
  }
  const delta = comparison.delta_basis_points;
  return delta === null ? "Comparison unavailable" : `${delta > 0 ? "+" : ""}${formatPoints(delta)} points`;
}

export function RecordedHistory({ entries, children }: { entries: HistoryEntry[]; children?: ReactNode }) {
  const points = readinessHistoryChart(entries);
  return <Card className="dashboard-panel" aria-labelledby="recorded-history">
    <div className="panel-heading"><h2 id="recorded-history">Readiness history</h2></div>
    {!entries.length ? <p role="status" className="muted-text">No recorded assessments.</p> : <>
      {points ? <div className="readiness-chart" aria-hidden="true" data-testid="recorded-readiness-chart">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={points} accessibilityLayer={false} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
            <CartesianGrid vertical={false} stroke="var(--chart-grid)" />
            <XAxis dataKey="date" axisLine={false} tickLine={false} minTickGap={28} tick={{ fill: "var(--muted-foreground)", fontSize: 12 }} />
            <YAxis domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} width={35} axisLine={false} tickLine={false}
              tick={{ fill: "var(--muted-foreground)", fontSize: 12 }} />
            <Line dataKey="score" type="linear" stroke="var(--chart-line)" strokeWidth={2.5} connectNulls={false} isAnimationActive={false} />
          </LineChart>
        </ResponsiveContainer>
      </div> : <p className="muted-text">No comparable history on this page.</p>}
      <div className="table-scroll" role="region" aria-label="Readiness history table" tabIndex={0}>
        <table className="data-table"><caption className="sr-only">Recorded assessments with score changes</caption>
          <thead><tr><th scope="col">Assessment time</th><th scope="col">Score</th><th scope="col">Coverage</th>
            <th scope="col">Critical findings</th><th scope="col">Change from previous</th></tr></thead>
          <tbody>{entries.map((entry) => <tr key={entry.assessment_id}>
            <th scope="row"><time dateTime={entry.assessed_at}>{utcLabel(entry.assessed_at)}</time></th>
            <td>{scoreLabel(entry.measurement)}{entry.measurement && <span className="dashboard-secondary">Formula {entry.measurement.formula_version}</span>}</td>
            <td>{entry.measurement ? `${formatPoints(entry.measurement.weighted_coverage_basis_points)}%` : "Unavailable"}</td>
            <td>{entry.critical_finding_count}</td><td>{comparisonText(entry.comparison)}</td>
          </tr>)}</tbody>
        </table>
      </div>
    </>}
    {children}
  </Card>;
}
