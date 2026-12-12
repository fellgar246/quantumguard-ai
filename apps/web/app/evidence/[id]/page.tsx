import { notFound } from "next/navigation";
import { EvidenceDetail } from "../../../components/evidence/detail";
import { WorkspaceBoundary } from "../../../components/workspace/session";
import { subjectFilter } from "../../../src/evidence";
import { scanIdPattern } from "../../../src/scans";

export const metadata = { title: "Signed evidence detail" };

export default async function EvidenceDetailPage({ params, searchParams }: PageProps<"/evidence/[id]">) {
  const { id } = await params;
  const { from, cursor } = await searchParams;
  if (!scanIdPattern.test(id)) notFound();
  return (
    <WorkspaceBoundary route="/evidence" section="Signed evidence" workspaceLanding="/evidence" restoreLocation>
      <EvidenceDetail key={id} id={id} from={subjectFilter(from)}
        cursor={typeof cursor === "string" && cursor.length <= 2048 ? cursor : ""} />
    </WorkspaceBoundary>
  );
}
