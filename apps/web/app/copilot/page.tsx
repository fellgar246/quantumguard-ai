import { PlanLookup } from "../../components/copilot/lookup";
import { WorkspaceBoundary } from "../../components/workspace/session";

export const metadata = { title: "Migration Copilot" };

export default function CopilotPage() {
  return <WorkspaceBoundary route="/copilot" section="Migration Copilot" workspaceLanding="/copilot">
    <PlanLookup />
  </WorkspaceBoundary>;
}
