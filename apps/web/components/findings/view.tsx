"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useRef } from "react";
import type { HistoryEntry } from "../../src/dashboard";
import {
  categories, dispositions, type Assessment, type Finding, type FindingsScope, type Readiness,
  findingFilters, findingListQuery, findingPath, findingsPath, severities,
} from "../../src/findings";
import { utcLabel } from "../../src/scans";
import type { Application, Page } from "../../src/workspace";
import { PageHeading } from "../layout/page-heading";
import { Button, Card, Input, Select } from "../ui/primitives";
import { RecordState, RegistryCard, usePagedRecord, useRecord } from "../workspace/records";
import { useWorkspace } from "../workspace/session";
import { ReadinessPanel } from "./readiness";

export function FindingsAccessDenied() {
  return <p className="registry-error" role="alert">Findings access requires an administrator or analyst.</p>;
}

export function FindingsView({ scope }: { scope: FindingsScope }) {
  const session = useWorkspace();
  return <div className="scan-stack findings-stack">
    <PageHeading title="Findings and readiness" description={session.active.name} />
    {session.active.role === "viewer" ? <FindingsAccessDenied /> :
      <FindingsWorkspace key={session.active.organization_id} scope={scope} />}
  </div>;
}

function FindingsWorkspace({ scope }: { scope: FindingsScope }) {
  const router = useRouter();
  const applications = usePagedRecord<Application>("applications", 0, { label: "Findings application pages" });
  const options = applications.result?.value?.items;
  return <>
    <RegistryCard title="Scope">
      {options ? <div className="scan-filters">
        <label>Application<Select value={scope.application_id ?? ""} onChange={(event) =>
          router.push(findingsPath({ application_id: event.target.value }))}>
          <option value="">Select an application</option>
          {scope.application_id && !options.some(({ id }) => id === scope.application_id) &&
            <option value={scope.application_id}>Selected application</option>}
          {options.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
        </Select></label>
      </div> : <RecordState result={applications.result} loading="Loading applications." />}
      {options && !options.length && <p role="status">No registered applications on this page.</p>}
      {applications.controls}
    </RegistryCard>
    {scope.application_id && <ApplicationFindings applicationId={scope.application_id} scope={scope} />}
  </>;
}

function ApplicationFindings({ applicationId, scope }: { applicationId: string; scope: FindingsScope }) {
  const record = useRecord<Readiness>(`applications/${applicationId}/readiness`, 0);
  const readiness = record?.value;
  if (!readiness) return <RecordState result={record} loading="Loading application readiness." />;
  const assessmentId = scope.assessment_id ?? readiness.assessment?.id;
  return <>
    <ReadinessPanel readiness={readiness} scope={scope} />
    {assessmentId ?
      <AssessmentFindings applicationId={applicationId} assessmentId={assessmentId} scope={scope} readiness={readiness} /> :
      <RegistryCard title="Findings"><p role="status">There are no assessments for this application.</p></RegistryCard>}
  </>;
}

function AssessmentFindings({ applicationId, assessmentId, scope, readiness }: {
  applicationId: string; assessmentId: string; scope: FindingsScope; readiness: Readiness;
}) {
  const router = useRouter();
  const history = usePagedRecord<HistoryEntry>(`applications/${applicationId}/readiness/history`, 0, { label: "Assessment pages" });
  const record = useRecord<Assessment>(`assessments/${assessmentId}`, 0);
  const options = history.result?.value?.items ?? [];
  const assessment = record?.value;
  return <Card className="dashboard-panel" aria-labelledby="assessment-findings">
    <div className="panel-heading"><div>
      <h2 id="assessment-findings">Assessment findings</h2>
      {assessment?.application_id === applicationId && <p>{assessment.finding_count} in this assessment · Catalog {assessment.policy.version}</p>}
    </div></div>
    <div className="findings-inset scan-stack">
      {!history.result?.value && <RecordState result={history.result} loading="Loading assessment history." />}
      <div className="scan-filters"><label>Assessment<Select value={assessmentId} onChange={(event) =>
        router.push(findingsPath({ ...findingFilters(scope), application_id: applicationId, assessment_id: event.target.value }))}>
        {!options.some(({ assessment_id }) => assessment_id === assessmentId) &&
          <option value={assessmentId}>{assessment?.application_id === applicationId ? utcLabel(assessment.created_at) : "Selected assessment"}</option>}
        {options.map(({ assessment_id, assessed_at }) => <option key={assessment_id} value={assessment_id}>
          {utcLabel(assessed_at)} · {assessment_id === readiness.assessment?.id ? "Latest" : assessment_id.slice(0, 8)}
        </option>)}
      </Select></label></div>
      {history.controls}
      {!assessment ? <RecordState result={record} loading="Checking the selected assessment." /> :
        assessment.application_id !== applicationId ?
          <p role="alert" className="registry-error">The requested assessment was not found for this application.</p> :
          <FindingFilterForm scope={scope} applicationId={applicationId} assessmentId={assessmentId} />}
    </div>
    {assessment?.application_id === applicationId && <FindingList scope={scope} assessment={assessment} readiness={readiness} />}
  </Card>;
}

function FindingFilterForm({ scope, applicationId, assessmentId }: { scope: FindingsScope; applicationId: string; assessmentId: string }) {
  const router = useRouter();
  return <form className="scan-filters" onSubmit={(event) => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(event.currentTarget));
    const filters = findingFilters({ ...values, rule_id: String(values.rule_id).trim().toUpperCase() });
    router.push(findingsPath({ application_id: applicationId, assessment_id: assessmentId, ...filters }));
  }}>
    <label>Severity<Select name="severity" defaultValue={scope.severity ?? ""}>
      <option value="">All severities</option>
      {Object.entries(severities).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
    </Select></label>
    <label>Risk category<Select name="category" defaultValue={scope.category ?? ""}>
      <option value="">All categories</option>
      {Object.entries(categories).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
    </Select></label>
    <label>Disposition<Select name="disposition" defaultValue={scope.disposition ?? ""}>
      <option value="">All dispositions</option>
      {Object.entries(dispositions).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
    </Select></label>
    <label>Rule ID<Input name="rule_id" defaultValue={scope.rule_id ?? ""} placeholder="PQC-001" maxLength={10}
      pattern="([Pp][Qq][Cc]|[Cc][Rr][Yy][Pp][Tt][Oo])-[0-9]{3}" title="Enter a rule ID such as PQC-001 or CRYPTO-001." /></label>
    <Button type="submit">Apply filters</Button>
    {(scope.severity || scope.category || scope.disposition || scope.rule_id) &&
      <Link className="button" href={findingsPath({ application_id: applicationId, assessment_id: assessmentId })} prefetch={false}>Clear filters</Link>}
  </form>;
}

function FindingList({ scope, assessment, readiness }: { scope: FindingsScope; assessment: Assessment; readiness: Readiness }) {
  const result = useRecord<Page<Finding>>(`assessments/${assessment.id}/findings?${findingListQuery(scope)}`, 0);
  const page = result?.value;
  const focused = useRef(false);
  const priorities = new Map((assessment.id === readiness.assessment?.id ? readiness.prioritized_findings : [])
    .map((finding) => [finding.finding_id, finding.priority_points]));
  const selected = {
    ...findingFilters(scope), cursor: scope.cursor, application_id: assessment.application_id, assessment_id: assessment.id,
  };
  if (!page) return <div className="findings-inset"><RecordState result={result} loading="Loading findings." /></div>;
  return <>
    {page.items.length ? <div className="table-scroll" role="region" aria-label="Findings table" tabIndex={0}>
      <table className="data-table"><caption className="sr-only">Findings in the selected assessment</caption>
        <thead><tr><th scope="col">Rule</th><th scope="col">Severity</th><th scope="col">Category</th><th scope="col">Disposition</th>
          <th scope="col">Evidence</th>{assessment.id === readiness.assessment?.id && <th scope="col">Priority points</th>}</tr></thead>
        <tbody>{page.items.map((finding) => <tr key={finding.id}>
          <th scope="row"><Link href={findingPath(finding.id, selected)} prefetch={false} ref={(node) => {
            if (node && scope.focus_finding === finding.id && !focused.current) {
              focused.current = true;
              node.focus();
            }
          }}>{finding.rule_id} · {finding.id.slice(7, 15)}</Link><span className="dashboard-secondary">Version {finding.rule_version}</span></th>
          <td>{severities[finding.base_severity]}</td><td>{categories[finding.category]}</td><td>{dispositions[finding.disposition]}</td>
          <td>{finding.evidence.source === "inventory" ? "Inventory" : "TLS"}</td>
          {assessment.id === readiness.assessment?.id && <td>{priorities.get(finding.id) ?? "—"}</td>}
        </tr>)}</tbody>
      </table>
    </div> : <p role="status" className="findings-inset">No findings match this selection.</p>}
    {(scope.cursor || page.next_cursor) && <nav className="pagination findings-inset" aria-label="Finding pages">
      {scope.cursor && <Link className="button" href={findingsPath({ ...selected, cursor: undefined })} prefetch={false}>First page</Link>}
      {page.next_cursor && <Link className="button" href={findingsPath({ ...selected, cursor: page.next_cursor })} prefetch={false}>Next page</Link>}
    </nav>}
  </>;
}
