"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { utcLabel } from "../../src/scans";
import { tlsComparisonPath, tlsProfiles, type TLSEvidence, type TLSJob } from "../../src/tls";
import { PageHeading } from "../layout/page-heading";
import { RecordState, RegistryCard, useRecord } from "../workspace/records";
import { useWorkspace } from "../workspace/session";

const verification = { verified: "Verified", failed: "Failed", unknown: "Unknown" };
const establishment = { classical_observed: "Classical observed", confirmed_hybrid: "Hybrid confirmed", unknown: "Unknown" };
const capability = { confirmed: "Confirmed", not_observed: "Not observed", unknown: "Unknown" };
const outcomes = { verified: "Verified handshake", inconclusive: "Inconclusive", blocked: "Blocked" };
const jobStatuses = { queued: "Queued", completed: "Completed", blocked: "Blocked", failed: "Failed" };
const reasons = {
  authorization_inactive: "The endpoint authorization is inactive.",
  scope_mismatch: "The approved scope changed.",
  address_policy: "The address did not meet the fixture policy.",
  resolution_unavailable: "The approved address could not be resolved.",
  timeout: "The handshake timed out.",
  handshake_failed: "The handshake failed.",
  certificate_verification_failed: "Certificate verification failed.",
  requester_not_permitted: "The requester no longer has permission.",
  invalid_tls_evidence: "The TLS evidence did not pass validation.",
  tls_executor_unavailable: "The TLS executor was unavailable.",
};

export function useTLSJob(id: string) {
  const [revision, setRevision] = useState(0);
  const result = useRecord<TLSJob>(id ? `tls-scans/${id}` : null, revision);
  useEffect(() => {
    if (result?.value?.status !== "queued") return;
    const timer = window.setTimeout(() => setRevision((value) => value + 1), 2000);
    return () => window.clearTimeout(timer);
  }, [result]);
  return result;
}

export function TLSAccessDenied() {
  return <p className="registry-error" role="alert">TLS access requires an administrator or analyst.</p>;
}

export function TLSDetail({ id }: { id: string }) {
  const session = useWorkspace();
  return <div className="scan-stack">
    <PageHeading title="TLS scan details" description={session.active.name} />
    <Link className="tls-link" href="/tls" prefetch={false}>Back to TLS analyzer</Link>
    {session.active.role === "viewer" ? <TLSAccessDenied /> : <TLSDetailRecord key={session.active.organization_id} id={id} />}
  </div>;
}

function TLSDetailRecord({ id }: { id: string }) {
  const result = useTLSJob(id);
  const job = result?.value;
  if (!job) return <RecordState result={result} loading="Loading the TLS scan." />;
  const comparison = tlsComparisonPath({
    "tls13-x25519-v1": job.scope.profile_id === "tls13-x25519-v1" ? job.id : "",
    "tls13-x25519mlkem768-v1": job.scope.profile_id === "tls13-x25519mlkem768-v1" ? job.id : "",
  });
  return <RegistryCard title={`${tlsProfiles[job.scope.profile_id]} TLS profile`}>
    <Link className="tls-link" href={comparison} prefetch={false}>Compare this scan</Link>
    <dl className="evidence-details">
      <div><dt>Scan ID</dt><dd><code>{job.id}</code></dd></div>
      <div><dt>Job status</dt><dd>{jobStatuses[job.status]}</dd></div>
      <div><dt>Application</dt><dd><Link className="tls-link" href={`/applications/${job.scope.application_id}`} prefetch={false}>Application registry</Link></dd></div>
      <div><dt>Endpoint ID</dt><dd><code>{job.scope.endpoint_id}</code></dd></div>
      <div><dt>Authorization ID</dt><dd><code>{job.scope.authorization_id}</code></dd></div>
      <div><dt>Correlation ID</dt><dd><code>{job.correlation_id}</code></dd></div>
      <div><dt>Queued at</dt><dd>{utcLabel(job.queued_at)}</dd></div>
      {job.attempt && <div><dt>Finished at</dt><dd>{utcLabel(job.attempt.finished_at)}</dd></div>}
    </dl>
    <TLSJobEvidence job={job} />
    {job.attempt?.evidence?.certificate_chain.length ? <CertificateChain evidence={job.attempt.evidence} /> : null}
  </RegistryCard>;
}

export function TLSJobEvidence({ job }: { job: TLSJob }) {
  const evidence = job.attempt?.evidence;
  if (!evidence) {
    const reason = job.attempt?.failure_code;
    const message = job.status === "queued" ? "Queued. Waiting for a TLS observation."
      : job.status === "blocked" ? "Scan blocked." : "The scan has no published observation.";
    return <><p role="status">{message}</p>{reason && <p>{reasons[reason]}</p>}</>;
  }
  return <>
    <dl className="evidence-details tls-observation">
      <div><dt>Outcome</dt><dd>{outcomes[evidence.outcome]}</dd></div>
      <div><dt>Requested profile</dt><dd><code>{job.scope.profile_id}</code></dd></div>
      <div><dt>Negotiated group</dt><dd>{evidence.negotiation?.group?.name ?? "Unknown"}</dd></div>
      <div><dt>Key establishment</dt><dd>{establishment[evidence.key_establishment]}</dd></div>
      <div><dt>Profile capability</dt><dd>{capability[evidence.profile_capability]}</dd></div>
      <div><dt>Certificate trust</dt><dd>{verification[evidence.certificate_trust]}</dd></div>
      <div><dt>Server identity</dt><dd>{verification[evidence.server_identity]}</dd></div>
      <div><dt>Handshake authentication</dt><dd>{verification[evidence.handshake_authentication]}</dd></div>
      <div><dt>Protocol</dt><dd>{evidence.negotiation?.protocol ?? "Unknown"}</dd></div>
      <div><dt>Cipher suite</dt><dd>{evidence.negotiation?.cipher_suite ?? "Unknown"}</dd></div>
      <div><dt>Source</dt><dd>{evidence.source === "fixture" ? "Synthetic fixture" : "Authorized endpoint"}</dd></div>
      <div><dt>Observed at</dt><dd>{utcLabel(evidence.observed_at)}</dd></div>
      <div><dt>Runtime</dt><dd>{evidence.runtime}</dd></div>
      <div><dt>Trust bundle</dt><dd><code>{evidence.trust_bundle_id}</code></dd></div>
    </dl>
    {evidence.reason && <p>{reasons[evidence.reason]}</p>}
  </>;
}

function CertificateChain({ evidence }: { evidence: TLSEvidence }) {
  return <details className="registry-disclosure">
    <summary>Certificate chain metadata</summary>
    <ol className="inventory-observations">
      {evidence.certificate_chain.map((certificate, index) => <li key={index}>
        <dl className="evidence-details">
          <div><dt>Signature algorithm</dt><dd>{certificate.signature_algorithm}</dd></div>
          <div><dt>Valid from</dt><dd>{utcLabel(certificate.not_before)}</dd></div>
          <div><dt>Valid through</dt><dd>{utcLabel(certificate.not_after)}</dd></div>
        </dl>
      </li>)}
    </ol>
  </details>;
}
