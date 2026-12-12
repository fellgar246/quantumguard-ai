import { EvaluationRunTable } from "../../components/evaluations/run-table";
import { WorkspaceBoundary } from "../../components/workspace/session";
import { splitFilterParam } from "../../src/evaluations";

export const metadata = { title: "Evaluations" };

export default async function EvaluationsPage({ searchParams }: PageProps<"/evaluations">) {
  const { split_filter } = await searchParams;
  const initialSplit = splitFilterParam(split_filter);
  return (
    <WorkspaceBoundary route="/evaluations" section="Evaluations" workspaceLanding="/evaluations">
      <EvaluationRunTable key={initialSplit || "all"} initialSplit={initialSplit} />
    </WorkspaceBoundary>
  );
}
