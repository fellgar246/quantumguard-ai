"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { scanIdPattern } from "../../src/scans";
import { tlsComparisonPath, tlsProfiles, type TLSJob, type TLSProfile, type TLSSelection } from "../../src/tls";
import { PageHeading } from "../layout/page-heading";
import { Button, Input } from "../ui/primitives";
import { RecordState, RegistryCard } from "../workspace/records";
import { useWorkspace } from "../workspace/session";
import { TLSAccessDenied, TLSJobEvidence, useTLSJob } from "./evidence";
import { TLSSubmission } from "./submission";

const classical = "tls13-x25519-v1";
const hybrid = "tls13-x25519mlkem768-v1";

export function TLSAnalyzer({ initialSelection }: { initialSelection: TLSSelection }) {
  const session = useWorkspace();
  return <div className="scan-stack">
    <PageHeading title="TLS analyzer" description={session.active.name} />
    {session.active.role === "viewer" ? <TLSAccessDenied /> :
      <AnalyzerWorkspace key={`${session.active.organization_id}/${initialSelection[classical]}/${initialSelection[hybrid]}`}
        initialSelection={initialSelection} />}
  </div>;
}

function AnalyzerWorkspace({ initialSelection }: { initialSelection: TLSSelection }) {
  const [selection, setSelection] = useState(initialSelection);
  const [draft, setDraft] = useState(initialSelection);
  const [error, setError] = useState("");
  const classicalResult = useTLSJob(selection[classical]);
  const hybridResult = useTLSJob(selection[hybrid]);
  const classicalJob = classicalResult?.value?.scope.profile_id === classical ? classicalResult.value : undefined;
  const hybridJob = hybridResult?.value?.scope.profile_id === hybrid ? hybridResult.value : undefined;
  const sameEndpoint = classicalJob && hybridJob &&
    classicalJob.scope.application_id === hybridJob.scope.application_id &&
    classicalJob.scope.endpoint_id === hybridJob.scope.endpoint_id;
  const scopeMismatch = classicalJob && hybridJob && !sameEndpoint;
  const differentBundles = sameEndpoint && classicalJob.attempt?.evidence && hybridJob.attempt?.evidence &&
    classicalJob.attempt.evidence.trust_bundle_id !== hybridJob.attempt.evidence.trust_bundle_id;

  function compare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const next = { [classical]: draft[classical].trim(), [hybrid]: draft[hybrid].trim() };
    if (Object.values(next).some((id) => id && !scanIdPattern.test(id))) {
      setError("Enter TLS scan IDs in UUID format.");
      return;
    }
    setError("");
    setSelection(next);
  }

  function selectQueued(job: TLSJob) {
    setError("");
    setDraft((previous) => ({ ...previous, [job.scope.profile_id]: job.id }));
    setSelection((previous) => ({ ...previous, [job.scope.profile_id]: job.id }));
  }

  return <>
    <TLSSubmission onQueued={selectQueued} />
    <RegistryCard title="Compare TLS profiles">
      <form className="workspace-form" onSubmit={compare}>
        <p>Compare two observations from the same registered endpoint by scan ID.</p>
        {([classical, hybrid] as const).map((profile) => <label key={profile}>{tlsProfiles[profile]} scan ID
          <Input value={draft[profile]} onChange={(event) => setDraft({ ...draft, [profile]: event.target.value })}
            maxLength={36} autoComplete="off" spellCheck={false} />
        </label>)}
        {error && <p className="registry-error" role="alert">{error}</p>}
        <Button type="submit">Load TLS scans</Button>
      </form>
      {scopeMismatch && <p className="registry-error" role="alert">Choose scans for the same application and endpoint.</p>}
      {differentBundles && <p role="status">These observations used different trust bundles.</p>}
      {sameEndpoint && <Link className="tls-link" href={tlsComparisonPath(selection)} prefetch={false}>Open this comparison</Link>}
      {(selection[classical] || selection[hybrid]) && <div className="tls-comparison">
        <ProfilePanel profile={classical} id={selection[classical]} result={classicalResult} comparable={!scopeMismatch} />
        <ProfilePanel profile={hybrid} id={selection[hybrid]} result={hybridResult} comparable={!scopeMismatch} />
      </div>}
    </RegistryCard>
  </>;
}

function ProfilePanel({ profile, id, result, comparable }: {
  profile: TLSProfile; id: string; result: ReturnType<typeof useTLSJob>; comparable: boolean;
}) {
  const label = tlsProfiles[profile];
  const job = result?.value;
  return <section aria-label={`${label} observation`}>
    <h3>{label}</h3>
    {!id ? <p>Select a {label.toLowerCase()} scan.</p> :
      !job ? <RecordState result={result} loading={`Loading the ${label.toLowerCase()} scan.`} /> :
      job.scope.profile_id !== profile ? <p className="registry-error" role="alert">This scan requested a different TLS profile.</p> : <>
        <Link className="tls-link" href={`/tls/${job.id}`} prefetch={false}>{label} scan details</Link>
        {comparable && <TLSJobEvidence job={job} />}
      </>}
  </section>;
}
