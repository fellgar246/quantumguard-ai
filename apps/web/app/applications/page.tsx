import { ApplicationRegistry } from "../../components/workspace/applications";
import { WorkspaceBoundary } from "../../components/workspace/session";

export default function ApplicationsPage() {
  return <WorkspaceBoundary route="/applications" section="Applications"><ApplicationRegistry /></WorkspaceBoundary>;
}
