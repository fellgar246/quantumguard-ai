import { FindingsView } from "../../components/findings/view";
import { WorkspaceBoundary } from "../../components/workspace/session";
import { findingsPath, findingsScope } from "../../src/findings";

export const metadata = { title: "Findings and readiness" };

export default async function FindingsPage({ searchParams }: PageProps<"/findings">) {
  const scope = findingsScope(await searchParams);
  return <WorkspaceBoundary route="/findings" section="Findings" workspaceLanding="/findings">
    <FindingsView key={findingsPath(scope)} scope={scope} />
  </WorkspaceBoundary>;
}
