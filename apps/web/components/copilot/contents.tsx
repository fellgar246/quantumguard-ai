import type { MouseEvent, ReactNode, Ref } from "react";
import {
  type Citation, citationUrl, type MigrationPlan, type PlanAction, planStatus,
  validationChecks, type ValidationReceipt,
} from "../../src/migration-plans";
import { utcLabel } from "../../src/scans";
import { Badge, Card } from "../ui/primitives";
import { RegistryCard } from "../workspace/records";

export function PlanAnchor({ target, children }: { target: string; children: ReactNode }) {
  const href = `#${target}`;

  function follow(event: MouseEvent<HTMLAnchorElement>) {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const heading = document.getElementById(target);
    if (!heading) return;
    event.preventDefault();
    // Keep the current router state when entering a fragment in browser history.
    if (window.location.hash !== href) window.history.pushState(window.history.state, "", href);
    heading.scrollIntoView({ block: "start" });
    heading.focus({ preventScroll: true });
  }

  return <a href={href} onClick={follow}>{children}</a>;
}

export function PlanStatus({ status }: { status: keyof typeof planStatus }) {
  const { tone, label } = planStatus[status];
  return <Badge className={`tone-${tone}`}>{label}</Badge>;
}

const issueLabels: Record<string, string> = {
  invalid_revision: "The revision format or hash is invalid.",
  scope_mismatch: "The revision does not match its authorized context.",
  policy_mismatch: "The revision does not match the active validation policy.",
  run_unavailable: "The originating run has no usable draft.",
  findings_unavailable: "The referenced findings are unavailable.",
  corpus_unavailable: "The required corpus is unavailable.",
  citation_missing: "A step has no citations.",
  citation_unavailable: "A cited fragment was unavailable to the run.",
  citation_provenance_mismatch: "Citation metadata does not match the retrieved source.",
  compatibility_unavailable: "Compatibility evidence is unavailable for this target.",
  compatibility_unsupported: "The active matrix marks this combination as unsupported.",
  compatibility_evidence_missing: "A compatibility check is missing its supporting citation.",
  compatibility_target_mismatch: "The compatibility check does not match the step target.",
  unreferenced_compatibility_check: "No step references this compatibility check.",
  algorithm_purpose_mismatch: "The algorithm is unsuitable for the requested purpose.",
  change_not_reviewed: "The proposed change or its procedures require policy review.",
  unreferenced_action: "No step references this action.",
  unresolved_unknowns: "The plan contains unresolved questions.",
  authentication_weakened: "The proposed content weakens authentication.",
  certificate_validation_weakened: "The proposed content weakens certificate validation.",
  server_identity_weakened: "The proposed content weakens server identity verification.",
  tls_downgrade: "The proposed content lowers the TLS protection level.",
};

export function ValidationResults({ receipt, headingRef }: {
  receipt: ValidationReceipt | null; headingRef: Ref<HTMLHeadingElement>;
}) {
  return <Card className="registry-card">
    <h2 id="plan-validation" ref={headingRef} tabIndex={-1}>Validation results</h2>
    {!receipt ? <p>No validation has been recorded for this revision.</p> : <>
      <div className="copilot-status">
        <PlanStatus status={receipt.report.status} />
        <p>Recorded <time dateTime={receipt.recorded_at}>{utcLabel(receipt.recorded_at)}</time></p>
      </div>
      <p>Policy {receipt.policy_version} · {receipt.active_matrix_version ? `Matrix ${receipt.active_matrix_version}` : "Matrix unavailable"}</p>
      <ul className="copilot-list" aria-label="Validation checks">
        {validationChecks.map(([key, label]) => {
          const check = receipt.report[key];
          return <li key={key}>
            <div className="copilot-status"><h3>{label}</h3><PlanStatus status={check.status} /></div>
            {check.issues.length > 0 && <ul>
              {check.issues.map((issue) => <li key={`${issue.code}:${issue.section}:${issue.index}`}>
                {issueLabels[issue.code] ?? issue.code}
              </li>)}
            </ul>}
          </li>;
        })}
      </ul>
    </>}
  </Card>;
}

function sourceLocation(citation: Citation) {
  switch (citation.location.kind) {
    case "pdf_page": return `Page ${citation.location.page}`;
    case "json_pointer": return citation.location.pointer || "Document root";
    case "text": return `Characters ${citation.start}–${citation.end}`;
  }
}

function CitationCard({ citation }: { citation: Citation }) {
  const url = citationUrl(citation.canonical_url);
  return <li id={`citation-${citation.chunk_id}`} tabIndex={-1}>
    <h3>{citation.source_id}</h3>
    <p>Version {citation.source_version} · {sourceLocation(citation)}</p>
    <p><code>{citation.chunk_id}</code></p>
    {url && <a href={url} target="_blank" rel="noopener noreferrer">Open source {citation.source_id}</a>}
  </li>;
}

function ProcedureList({ title, section, actions }: { title: string; section: "tests" | "rollback"; actions: PlanAction[] }) {
  return <Card className="registry-card">
    <h2 id={`plan-${section}`} tabIndex={-1}>{title}</h2>
    <ol className="copilot-list">
      {actions.map((action) => <li key={action.id} id={`plan-${section}-${action.id}`} tabIndex={-1}>
        <h3>{action.id}</h3>
        <p className="copilot-text">{action.instruction}</p>
        <p className="copilot-text"><strong>Expected result</strong> {action.expected_result}</p>
      </li>)}
    </ol>
  </Card>;
}

export function PlanContents({ plan }: { plan: MigrationPlan }) {
  const citationLabels = new Map(plan.citations.map((citation) => [citation.chunk_id, citation.source_id]));
  const notes = [
    ["Prerequisites", plan.prerequisites],
    ["Assumptions", plan.assumptions],
    ["Unknowns", plan.unknowns],
  ] as const;
  return <>
    <Card className="registry-card">
      <h2 id="plan-steps" tabIndex={-1}>Migration steps</h2>
      <ol className="copilot-list">
        {plan.steps.map((step) => <li key={step.id}>
          <h3 className="copilot-text">{step.objective}</h3>
          <p><code>{step.target.id}</code> · {step.target.kind} · {step.target.version}</p>
          <p className="copilot-text">{step.proposed_change}</p>
          <p className="copilot-text"><strong>Impact</strong> {step.impact}</p>
          {step.depends_on.length > 0 && <p><strong>Depends on</strong> {step.depends_on.join(", ")}</p>}
          {step.citation_ids.length > 0 && <p className="copilot-status"><strong>Citations</strong>
            {step.citation_ids.map((id) => <PlanAnchor key={id} target={`citation-${id}`}>{citationLabels.get(id) ?? "Unresolved citation"}</PlanAnchor>)}
          </p>}
          <p className="copilot-status"><strong>Tests</strong>
            {step.test_ids.map((id) => <PlanAnchor key={id} target={`plan-tests-${id}`}>{id}</PlanAnchor>)}
          </p>
          <p className="copilot-status"><strong>Rollback</strong>
            {step.rollback_ids.map((id) => <PlanAnchor key={id} target={`plan-rollback-${id}`}>{id}</PlanAnchor>)}
          </p>
        </li>)}
      </ol>
    </Card>
    {notes.map(([title, entries]) => entries.length > 0 && <RegistryCard key={title} title={title}>
      <ul className="copilot-list">
        {entries.map((entry, index) => <li key={index} className="copilot-text">{entry}</li>)}
      </ul>
    </RegistryCard>)}
    {plan.compatibility_checks.length > 0 && <RegistryCard title="Compatibility claims">
      <ul className="copilot-list">
        {plan.compatibility_checks.map((check) => <li key={check.id}>
          <code>{check.library_id}</code> {check.library_version} · {check.algorithm_id} · {check.purpose.replaceAll("_", " ")}
        </li>)}
      </ul>
    </RegistryCard>}
    <Card className="registry-card">
      <h2 id="plan-citations" tabIndex={-1}>Citations</h2>
      {plan.citations.length + plan.unresolved_citation_ids.length === 0 ? <p>This revision has no citations.</p> :
        <ul className="copilot-list">
          {plan.citations.map((citation) => <CitationCard key={citation.chunk_id} citation={citation} />)}
          {plan.unresolved_citation_ids.map((id) => <li key={id} id={`citation-${id}`} tabIndex={-1}>
            <h3>Unresolved citation</h3>
            <p><code>{id}</code></p>
          </li>)}
        </ul>}
    </Card>
    <div className="copilot-procedures">
      <ProcedureList title="Test plan" section="tests" actions={plan.test_plan} />
      <ProcedureList title="Rollback" section="rollback" actions={plan.rollback} />
    </div>
  </>;
}
