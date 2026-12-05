import { ApplicationRegistry } from "../../components/workspace/applications";
import { WorkspaceBoundary } from "../../components/workspace/session";

export const metadata = { title: "Applications" };

export default function ApplicationsPage() {
  return <WorkspaceBoundary route="/applications" section="Applications"><ApplicationRegistry /></WorkspaceBoundary>;
}
