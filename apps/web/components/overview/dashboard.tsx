"use client";

import { Boxes, Gauge, ScanLine, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import {
  coverageDimensions, type Dashboard, dashboardQuery, formatPoints, type Measurement,
  type Portfolio, portfolioReasons, type RecordedApplication, scoreLabel,
} from "../../src/dashboard";
import { findingsPath } from "../../src/findings";
import { utcLabel } from "../../src/scans";
import { PageHeading } from "../layout/page-heading";
import { Button, Card } from "../ui/primitives";
import { RecordState, useRecord } from "../workspace/records";
import { useWorkspace } from "../workspace/session";
import { RecordedHistory } from "./recorded-history";

function overviewLink(application?: string, cursor?: string | null) {
  const query = dashboardQuery(application, cursor);
  return query.size ? `/overview?${query}` : "/overview";
}

function PortfolioSummary({ portfolio }: { portfolio: Portfolio }) {
  const { eligible_applications: eligible, measured_applications: measured, scored_applications: scored } = portfolio;
  const reason = portfolio.insufficient_reason;
  const metrics = [
    { title: "Applications", value: eligible, detail: `${measured} with a recorded measurement`, icon: Boxes, tone: "information" },
    { title: "Readiness score", value: portfolio.score_basis_points === null ? "—" : formatPoints(portfolio.score_basis_points),
      unit: portfolio.score_basis_points === null ? undefined : "/ 100", detail: reason ? portfolioReasons[reason] : "Latest recorded portfolio",
      formula: portfolio.formula_version, icon: Gauge, tone: "information" },
    { title: "Scored applications", value: scored, detail: `${scored} of ${eligible} eligible applications`, icon: ScanLine, tone: "information" },
    { title: "Critical findings", value: portfolio.critical_finding_count,
      detail: `Across ${portfolio.applications_with_critical_findings} applications`, icon: TriangleAlert, tone: "critical" },
  ];
  return <div className="metric-grid" aria-label="Recorded readiness metrics">
    {metrics.map(({ title, value, unit, detail, formula, icon: Icon, tone }) => <Card className="metric-card" key={title} aria-label={title}>
      <div className="metric-heading"><h2>{title}</h2><span className={`metric-icon tone-${tone}`}><Icon size={18} aria-hidden="true" /></span></div>
      <p className="metric-value">{value}{unit && <span>{unit}</span>}</p>
      <p className="muted-text">{detail}</p>
      {formula && <p className="muted-text">Formula {formula}</p>}
    </Card>)}
  </div>;
}

function coverageLabel(measurement: Measurement | null) {
  return measurement ? `${formatPoints(measurement.weighted_coverage_basis_points)}%` : "Unavailable";
}

function DashboardPages({ application, hasCursor, next, label }: {
  application?: string; hasCursor: boolean; next: string | null; label: string;
}) {
  if (!hasCursor && !next) return null;
  return <nav className="pagination" aria-label={label}>
    {hasCursor && <Link className="button" href={overviewLink(application)} prefetch={false}>First page</Link>}
    {next && <Link className="button" href={overviewLink(application, next)} prefetch={false}>Next page</Link>}
  </nav>;
}

function ApplicationSummaries({ items, hasCursor, next }: { items: RecordedApplication[]; hasCursor: boolean; next: string | null }) {
  return <Card className="dashboard-panel" aria-labelledby="dashboard-applications">
    <div className="panel-heading"><h2 id="dashboard-applications">Application readiness</h2></div>
    {items.length ? <div className="table-scroll" role="region" aria-label="Application readiness table" tabIndex={0}>
      <table className="data-table"><caption className="sr-only">Latest recorded readiness by application</caption>
        <thead><tr><th scope="col">Application</th><th scope="col">Score</th><th scope="col">Coverage</th>
          <th scope="col">Critical findings</th><th scope="col">Last assessed</th></tr></thead>
        <tbody>{items.map((app) => {
          const inventory = app.measurement?.coverage.inventory;
          return <tr key={app.application_id}>
            <th scope="row"><Link href={overviewLink(app.application_id)} prefetch={false}>{app.application_name}</Link></th>
            <td>{scoreLabel(app.measurement)}</td>
            <td>{coverageLabel(app.measurement)}{inventory && <span className="dashboard-secondary">
              {inventory.eligible_units ? `${inventory.covered_units} of ${inventory.eligible_units} inventory files` : "Inventory baseline unavailable"}
            </span>}</td>
            <td>{app.critical_finding_count ? <Link href={findingsPath({ application_id: app.application_id, severity: "critical" })}
              prefetch={false} aria-label={`Critical findings for ${app.application_name}`}>{app.critical_finding_count}</Link> : 0}</td>
            <td>{app.latest_assessed_at ? <time dateTime={app.latest_assessed_at}>{utcLabel(app.latest_assessed_at)}</time> : "Not assessed"}</td>
          </tr>;
        })}</tbody>
      </table>
    </div> : <p className="muted-text" role="status">No registered applications on this page.</p>}
    <DashboardPages hasCursor={hasCursor} next={next} label="Application pages" />
  </Card>;
}

function ApplicationCoverage({ application }: { application: RecordedApplication }) {
  const recorded = application.measurement;
  return <Card className="dashboard-panel" aria-labelledby="application-coverage">
    <div className="panel-heading">
      <div><h2 id="application-coverage">{application.application_name}</h2>
        <p>{application.latest_assessed_at ? <>Last assessed <time dateTime={application.latest_assessed_at}>
          {utcLabel(application.latest_assessed_at)}</time></> : "No recorded assessment"}</p></div>
      <div className="scan-filters">
        <Link className="button" href={findingsPath({ application_id: application.application_id })} prefetch={false}>Findings and readiness</Link>
        <Link className="button" href={`/applications/${application.application_id}`} prefetch={false}>Application details</Link>
      </div>
    </div>
    <dl className="dashboard-facts">
      <div><dt>Application score</dt><dd>{scoreLabel(recorded)}</dd></div>
      <div><dt>Weighted coverage</dt><dd>{coverageLabel(recorded)}</dd></div>
      <div><dt>Critical findings</dt><dd>{application.critical_finding_count}</dd></div>
      {recorded && <div><dt>Readiness formula</dt><dd>{recorded.formula_version}</dd></div>}
    </dl>
    {recorded && <div className="table-scroll" role="region" aria-label="Coverage by dimension" tabIndex={0}>
      <table className="data-table dashboard-coverage"><caption className="sr-only">Recorded coverage denominators</caption>
        <thead><tr><th scope="col">Dimension</th><th scope="col">Weight</th><th scope="col">Covered</th><th scope="col">Eligible</th></tr></thead>
        <tbody>{(Object.keys(coverageDimensions) as (keyof typeof coverageDimensions)[]).map((dimension) => {
          const coverage = recorded.coverage[dimension];
          return <tr key={dimension}>
            <th scope="row">{coverageDimensions[dimension]}</th>
            <td>{coverage ? `${coverage.weight}%` : "Unavailable"}</td>
            <td>{coverage?.not_applicable_reason ? "Not applicable" : coverage?.covered_units ?? "Unavailable"}</td>
            <td>{coverage?.not_applicable_reason ? "Not applicable" : coverage?.eligible_units || "Baseline unavailable"}</td>
          </tr>;
        })}</tbody>
      </table>
    </div>}
  </Card>;
}

export function DashboardOverview({ query }: { query: string }) {
  const session = useWorkspace();
  return <div className="dashboard-stack">
    <PageHeading title="Security overview" description={`${session.active.name} · Recorded readiness`} />
    {session.active.role === "viewer"
      ? <p role="alert" className="registry-error">Dashboard access requires an administrator or analyst.</p>
      : <DashboardContent key={session.active.organization_id} query={query} />}
  </div>;
}

function DashboardContent({ query }: { query: string }) {
  const [revision, refresh] = useState(0);
  const result = useRecord<Dashboard>(query ? `dashboard?${query}` : "dashboard", revision);
  const dashboard = result?.value;
  const hasCursor = new URLSearchParams(query).has("cursor");
  if (!dashboard) return <>
    <RecordState result={result} loading="Loading recorded readiness." />
    {result?.error && <div className="dashboard-recovery">
      {query && <Link className="button" href="/overview" prefetch={false}>All applications</Link>}
      {(!result.errorStatus || result.errorStatus >= 500) && <Button onClick={() => refresh((value) => value + 1)}>Retry</Button>}
    </div>}
  </>;
  return <>
    <PortfolioSummary portfolio={dashboard.portfolio} />
    {dashboard.scope === "workspace" ? <ApplicationSummaries items={dashboard.applications.items}
      hasCursor={hasCursor} next={dashboard.applications.next_cursor} /> : <>
      <Link href="/overview" prefetch={false}>All applications</Link>
      <ApplicationCoverage application={dashboard.application} />
      <RecordedHistory entries={dashboard.history.items}>
        <DashboardPages application={dashboard.application.application_id} hasCursor={hasCursor}
          next={dashboard.history.next_cursor} label="Readiness history pages" />
      </RecordedHistory>
    </>}
  </>;
}
