"use client";

import Link from "next/link";
import { useEffect, useRef } from "react";
import {
  categories, dispositions, type Assessment, type Finding, type FindingsScope, type Readiness,
  findingsPath, priorityFactors, severities,
} from "../../src/findings";
import { utcLabel } from "../../src/scans";
import { PageHeading } from "../layout/page-heading";
import { RecordState, RegistryCard, useRecord } from "../workspace/records";
import { useWorkspace } from "../workspace/session";
import { FindingsAccessDenied } from "./view";

type DetailProps = { id: string; assessmentId: string; scope: FindingsScope; fromCritical: boolean };

export function FindingDetail(props: DetailProps) {
  const session = useWorkspace();
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, []);
  return <div className="scan-stack findings-stack">
    <PageHeading title="Finding details" description={session.active.name} headingRef={heading} />
    {session.active.role === "viewer" ? <FindingsAccessDenied /> :
      <DetailRecord key={session.active.organization_id} {...props} />}
  </div>;
}

function DetailRecord({ id, assessmentId, scope, fromCritical }: DetailProps) {
  const record = useRecord<Assessment>(`assessments/${assessmentId}`, 0);
  const assessment = record?.value;
  const allowed = assessment && (!scope.application_id || scope.application_id === assessment.application_id);
  const finding = useRecord<Finding>(allowed ? `assessments/${assessmentId}/findings/${id}` : null, 0);
  const back = allowed ? findingsPath({
    ...scope,
    application_id: assessment.application_id,
    focus_finding: fromCritical ? undefined : id,
    focus_critical: fromCritical ? id : undefined,
  }) : "/findings";
  return <>
    <Link className="finding-link" href={back} prefetch={false}>Back to findings</Link>
    {!assessment ? <RecordState result={record} loading="Checking the assessment." /> :
      !allowed ? <p role="alert" className="registry-error">The requested assessment was not found for this application.</p> :
      !finding?.value ? <RecordState result={finding} loading="Loading the finding." /> :
      <FindingRecord finding={finding.value} assessment={assessment} />}
  </>;
}

function FindingRecord({ finding, assessment }: { finding: Finding; assessment: Assessment }) {
  const current = useRecord<Readiness>(`applications/${assessment.application_id}/readiness`, 0);
  const priority = current?.value?.assessment?.id === assessment.id ?
    current.value.prioritized_findings.find(({ finding_id }) => finding_id === finding.id) : undefined;
  const confidence = finding.observed_facts.confidence;
  return <>
    <RegistryCard title={finding.rule_id}>
      <p>{finding.rationale}</p>
      <dl className="evidence-details">
        <div><dt>Severity</dt><dd>{severities[finding.base_severity]}</dd></div>
        <div><dt>Confidence</dt><dd>{typeof confidence === "string" ? confidence : "Not recorded"}</dd></div>
        <div><dt>Risk category</dt><dd>{categories[finding.category]}</dd></div>
        <div><dt>Disposition</dt><dd>{dispositions[finding.disposition]}</dd></div>
        <div><dt>Rule version</dt><dd>{finding.rule_version}</dd></div>
        <div><dt>Recommended action</dt><dd>{finding.recommendation_category.replaceAll("_", " ")}</dd></div>
        {priority && <div><dt>Contextual priority</dt><dd>{priority.priority_points} points
          {priority.adjustments.length > 0 && <ul>{priority.adjustments.map(({ factor, points }) =>
            <li key={factor}>{priorityFactors[factor]} · +{points}</li>)}</ul>}</dd></div>}
      </dl>
    </RegistryCard>
    <RegistryCard title="Evidence and provenance">
      <EvidenceProvenance evidence={finding.evidence} assessment={assessment} />
      <FactList title="Observed facts" facts={finding.observed_facts} />
      <FactList title="Matched facts" facts={finding.matched_facts} />
    </RegistryCard>
    <RegistryCard title="Rule references">
      <ul className="registry-list">
        {finding.references.map(({ id, title, edition, location }) => <li key={id}><div>
          {location.startsWith("https://") ? <a className="finding-link" href={location}>{title}</a> : <strong>{title}</strong>}
          <span>{id} · {edition}</span>
          {!location.startsWith("https://") && <code>{location}</code>}
        </div></li>)}
      </ul>
    </RegistryCard>
  </>;
}

function EvidenceProvenance({ evidence, assessment }: { evidence: Finding["evidence"]; assessment: Assessment }) {
  return <dl className="evidence-details">
    <div><dt>Assessment ID</dt><dd><code>{assessment.id}</code></dd></div>
    <div><dt>Assessed at</dt><dd>{utcLabel(assessment.created_at)}</dd></div>
    <div><dt>Input digest</dt><dd><code>{assessment.input_digest}</code></dd></div>
    <div><dt>Catalog version</dt><dd>{assessment.policy.version}</dd></div>
    <div><dt>Catalog digest</dt><dd><code>{assessment.policy.digest}</code></dd></div>
    <div><dt>Evidence digest</dt><dd><code>{evidence.evidence_digest}</code></dd></div>
    {evidence.source === "inventory" ? <>
      <div><dt>Source</dt><dd><Link className="finding-link" prefetch={false}
        href={`/scans/${evidence.scan_id}?${new URLSearchParams({ asset_id: evidence.asset_id })}#scan-evidence`}>Open scan evidence for this asset</Link></dd></div>
      <div><dt>Approved snapshot</dt><dd><code>{assessment.approved_snapshot}</code></dd></div>
      <div><dt>Processed snapshot</dt><dd><code>{evidence.snapshot_id}</code></dd></div>
      <div><dt>Asset ID</dt><dd><code>{evidence.asset_id}</code></dd></div>
      <div><dt>Observation hash</dt><dd><code>{evidence.evidence_hash}</code></dd></div>
      {assessment.inventory_coverage && <div><dt>Recorded inventory coverage</dt><dd>
        {assessment.inventory_coverage.files_analyzed} of {assessment.inventory_coverage.files_eligible} files · {assessment.inventory_coverage.status}
      </dd></div>}
    </> : <>
      <div><dt>Source</dt><dd><Link className="finding-link" prefetch={false} href={`/tls/${evidence.tls_scan_id}`}>Open TLS observation</Link>
        {evidence.origin === "fixture" && <span className="dashboard-secondary">Synthetic fixture</span>}</dd></div>
      <div><dt>Attempt ID</dt><dd><code>{evidence.attempt_id}</code></dd></div>
      <div><dt>TLS profile</dt><dd>{evidence.profile_id}</dd></div>
      <div><dt>Observed at</dt><dd>{utcLabel(evidence.observed_at)}</dd></div>
    </>}
  </dl>;
}

function FactList({ title, facts }: { title: string; facts: Finding["observed_facts"] }) {
  return <details className="registry-disclosure">
    <summary>{title}</summary>
    <dl className="evidence-details">
      {Object.entries(facts).map(([field, value]) =>
        <div key={field}><dt>{field.replaceAll("_", " ")}</dt><dd>{value}</dd></div>)}
    </dl>
  </details>;
}
