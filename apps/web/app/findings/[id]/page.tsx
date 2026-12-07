import { notFound } from "next/navigation";
import { FindingDetail } from "../../../components/findings/detail";
import { WorkspaceBoundary } from "../../../components/workspace/session";
import { findingsScope } from "../../../src/findings";
import { assetIdPattern } from "../../../src/scans";

export const metadata = { title: "Finding details" };

export default async function FindingPage({ params, searchParams }: PageProps<"/findings/[id]">) {
  const { id } = await params;
  const query = await searchParams;
  const scope = findingsScope(query);
  const currentAssessment = findingsScope({ assessment_id: query.source_assessment_id }).assessment_id;
  const assessmentId = currentAssessment ?? scope.assessment_id;
  const findingId = `sha256:${id}`;
  if (!assetIdPattern.test(findingId) || !assessmentId) notFound();
  return <WorkspaceBoundary route="/findings" section="Findings" workspaceLanding="/findings">
    <FindingDetail key={`${assessmentId}/${id}`} id={findingId} assessmentId={assessmentId} scope={scope} fromCritical={Boolean(currentAssessment)} />
  </WorkspaceBoundary>;
}
