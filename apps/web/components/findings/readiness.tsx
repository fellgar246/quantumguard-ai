import Link from "next/link";
import { useRef } from "react";
import { coverageDimensions, formatPoints } from "../../src/dashboard";
import { findingPath, insufficientReasons, inventoryStates, type FindingsScope, type Readiness } from "../../src/findings";
import { utcLabel } from "../../src/scans";
import { Card } from "../ui/primitives";

export function ReadinessPanel({ readiness, scope }: { readiness: Readiness; scope: FindingsScope }) {
  const { score_basis_points: score, assessment } = readiness;
  const focused = useRef(false);
  return <>
    {assessment && <Card className="dashboard-panel" aria-labelledby="current-criticals">
      <div className="panel-heading"><div>
        <h2 id="current-criticals">Current critical findings</h2>
        <p>{readiness.critical_finding_count} in the latest assessment</p>
      </div></div>
      {readiness.critical_finding_ids.length > 0 && <ul className="registry-list critical-findings">
        {readiness.prioritized_findings.filter(({ base_severity }) => base_severity === "critical").map((finding) => (
          <li key={finding.finding_id}>
            <Link href={findingPath(finding.finding_id, scope, assessment.id)} prefetch={false} ref={(node) => {
              if (node && scope.focus_critical === finding.finding_id && !focused.current) {
                focused.current = true;
                node.focus();
              }
            }}>{finding.rule_id} · {finding.finding_id.slice(7, 15)}</Link>
            <span>{finding.priority_points} priority points</span>
          </li>
        ))}
      </ul>}
    </Card>}
    <Card className="dashboard-panel" aria-labelledby="current-readiness">
      <div className="panel-heading"><div>
        <h2 id="current-readiness">Current application readiness</h2>
        <p>{assessment ? <>Latest assessment <time dateTime={assessment.created_at}>{utcLabel(assessment.created_at)}</time></> : "No recorded assessment"}</p>
      </div></div>
      <dl className="dashboard-facts">
        <div><dt>Readiness score</dt><dd>{score === null ? "Insufficient evidence" : `${formatPoints(score)} / 100`}</dd></div>
        <div><dt>Weighted coverage</dt><dd>{formatPoints(readiness.weighted_coverage_basis_points)}%</dd></div>
        <div><dt>Formula</dt><dd>{readiness.formula_version}</dd></div>
        <div><dt>Inventory evidence</dt><dd>{inventoryStates[readiness.inventory_state]}</dd></div>
        <div><dt>TLS fixture endpoints</dt><dd>{readiness.tls_fixture_endpoints}</dd></div>
      </dl>
      {readiness.insufficient_reason && <p className="findings-inset">{insufficientReasons[readiness.insufficient_reason]}</p>}
      <div className="table-scroll" role="region" aria-label="Readiness dimensions" tabIndex={0}>
        <table className="data-table"><caption className="sr-only">Current readiness by dimension</caption>
          <thead><tr><th scope="col">Dimension</th><th scope="col">Weight</th><th scope="col">Coverage</th>
            <th scope="col">Evidence counts</th><th scope="col">Credit</th></tr></thead>
          <tbody>{(Object.entries(coverageDimensions) as [keyof typeof coverageDimensions, string][]).map(([key, label]) => {
            const dimension = readiness.dimensions[key];
            const evidence = dimension.evidence;
            return <tr key={key}>
              <th scope="row">{label}</th>
              <td>{dimension.weight}%</td>
              {"reason" in evidence ? <td colSpan={3}>Not applicable · {evidence.reason === "no_tls_endpoints" ?
                "No TLS endpoints" : "No cryptographic usage"}</td> : <>
                <td>{dimension.covered_units} of {dimension.eligible_units}{dimension.eligible_units === 0 && " · Baseline unavailable"}</td>
                <td>{evidence.passed} passed · {evidence.failed} failed · {evidence.unknown} unknown</td>
                <td>{dimension.credit_denominator ? `${dimension.credit_numerator} of ${dimension.credit_denominator}` : "Unavailable"}
                  {dimension.credit_ceiling !== null && <span className="dashboard-secondary">{dimension.credit_ceiling}% risk ceiling</span>}</td>
              </>}
            </tr>;
          })}</tbody>
        </table>
      </div>
      <details className="findings-inset registry-disclosure">
        <summary>Priority context</summary>
        <dl className="evidence-details">
          <div><dt>Priority policy</dt><dd>{readiness.priority_version}</dd></div>
          <div><dt>Application criticality</dt><dd>{readiness.priority_context.application_criticality}</dd></div>
          <div><dt>Production environment</dt><dd>{readiness.priority_context.production ? "Yes" : "No"}</dd></div>
          <div><dt>Data sensitivity</dt><dd>{readiness.priority_context.sensitivity}</dd></div>
          <div><dt>Confidentiality until</dt><dd>{readiness.priority_context.confidentiality_until}</dd></div>
          <div><dt>Exposure</dt><dd>Unknown</dd></div>
        </dl>
      </details>
    </Card>
  </>;
}
