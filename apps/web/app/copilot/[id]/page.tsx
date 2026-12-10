import { notFound } from "next/navigation";
import { PlanDetail } from "../../../components/copilot/detail";
import { WorkspaceBoundary } from "../../../components/workspace/session";
import { planRevision } from "../../../src/migration-plans";
import { scanIdPattern } from "../../../src/scans";

export const metadata = { title: "Migration plan" };

export default async function CopilotPlanPage({ params, searchParams }: PageProps<"/copilot/[id]">) {
  const { id } = await params;
  const { revision: requested } = await searchParams;
  const revision = planRevision(requested);
  if (!scanIdPattern.test(id) || (requested !== undefined && revision === undefined)) notFound();

  return <WorkspaceBoundary route="/copilot" section="Migration Copilot" workspaceLanding="/copilot" restoreLocation>
    <PlanDetail key={`${id}:${revision ?? "latest"}`} id={id} revision={revision} />
  </WorkspaceBoundary>;
}
