import { EvidenceList } from "../../components/evidence/list";
import { WorkspaceBoundary } from "../../components/workspace/session";
import { subjectFilter } from "../../src/evidence";
import { scanIdPattern } from "../../src/scans";

export const metadata = { title: "Signed evidence" };

export default async function EvidencePage({ searchParams }: PageProps<"/evidence">) {
  const { subject_kind, sign_kind, sign_id, focus_artifact, cursor } = await searchParams;
  const initialKind = subjectFilter(subject_kind);
  const signKind = sign_kind === "remediation_reassessment" ? sign_kind : "cbom_export";
  const signId = typeof sign_id === "string" && scanIdPattern.test(sign_id) ? sign_id : "";
  const focusId = typeof focus_artifact === "string" && scanIdPattern.test(focus_artifact) ? focus_artifact : "";
  const initialCursor = typeof cursor === "string" && cursor.length <= 2048 ? cursor : "";
  return (
    <WorkspaceBoundary route="/evidence" section="Signed evidence" workspaceLanding="/evidence">
      <EvidenceList key={JSON.stringify([initialKind, signKind, signId, focusId, initialCursor])}
        initialKind={initialKind} initialCursor={initialCursor} focusId={focusId} signKind={signKind} signId={signId} />
    </WorkspaceBoundary>
  );
}
