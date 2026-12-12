"use client";

import Link from "next/link";
import {
  evidenceSubjectLabels,
  type EvidenceSubjectKind,
  type SignedArtifactDetail,
} from "../../src/evidence";
import { utcLabel } from "../../src/scans";
import { PageHeading } from "../layout/page-heading";
import { Card } from "../ui/primitives";
import { RecordState, useRecord } from "../workspace/records";
import { SignatureVerificationCard } from "./verification-card";

export function EvidenceDetail({ id, from }: { id: string; from: EvidenceSubjectKind | "" }) {
  const result = useRecord<SignedArtifactDetail>(`artifacts/${id}`, 0);
  const artifact = result?.value;
  const backHref = from ? `/evidence?subject_kind=${encodeURIComponent(from)}` : "/evidence";

  return (
    <div className="page-stack">
      <p>
        <Link className="text-link" href={backHref} prefetch={false}>
          Back to signed evidence
        </Link>
      </p>

      <PageHeading
        title={artifact ? evidenceSubjectLabels[artifact.subject.kind] : "Signed evidence detail"}
        description="Inspect exported object binding, provenance and run server-side verification."
      />

      {!artifact ? (
        <Card className="registry-card">
          <RecordState result={result} loading="Loading signed evidence manifest." />
        </Card>
      ) : (
        <>
          <Card className="registry-card" aria-labelledby="evidence-binding-heading">
            <h2 id="evidence-binding-heading">Manifest binding &amp; provenance</h2>
            <dl className="metadata-grid">
              <div>
                <dt>Manifest ID</dt>
                <dd><code>{artifact.id}</code></dd>
              </div>
              <div>
                <dt>Exported object</dt>
                <dd>
                  {evidenceSubjectLabels[artifact.subject.kind]} · <code>{artifact.subject.object_id}</code>
                </dd>
              </div>
              <div>
                <dt>Application ID</dt>
                <dd><code>{artifact.application_id}</code></dd>
              </div>
              <div>
                <dt>Snapshot</dt>
                <dd><code className="break-all">{artifact.snapshot_id}</code></dd>
              </div>
              <div>
                <dt>Created at</dt>
                <dd><time dateTime={artifact.created_at}>{utcLabel(artifact.created_at)}</time></dd>
              </div>
              {artifact.provenance.scanner_version ? (
                <div>
                  <dt>Scanner version</dt>
                  <dd><code>{artifact.provenance.scanner_version}</code></dd>
                </div>
              ) : null}
              {artifact.provenance.cbom_schema_version ? (
                <div>
                  <dt>CBOM schema</dt>
                  <dd><code>CycloneDX {artifact.provenance.cbom_schema_version}</code></dd>
                </div>
              ) : null}
            </dl>
          </Card>

          <SignatureVerificationCard artifact={artifact} />
        </>
      )}
    </div>
  );
}
