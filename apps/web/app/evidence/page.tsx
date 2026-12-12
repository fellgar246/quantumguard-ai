import { EvidenceList } from "../../components/evidence/list";
import { WorkspaceBoundary } from "../../components/workspace/session";
import { subjectFilter } from "../../src/evidence";

export const metadata = { title: "Signed evidence" };

export default async function EvidencePage({ searchParams }: PageProps<"/evidence">) {
  const { subject_kind } = await searchParams;
  const initialKind = subjectFilter(subject_kind);
  return (
    <WorkspaceBoundary route="/evidence" section="Signed evidence" workspaceLanding="/evidence">
      <EvidenceList key={initialKind || "all"} initialKind={initialKind} />
    </WorkspaceBoundary>
  );
}
