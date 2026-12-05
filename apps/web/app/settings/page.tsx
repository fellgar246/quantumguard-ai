import { WorkspaceBoundary } from "../../components/workspace/session";
import { WorkspaceSettings } from "../../components/workspace/settings";
import { validateWorkspacePage } from "../../src/require-workspace";

export const metadata = { title: "Settings" };

export default async function SettingsPage() {
  if (!await validateWorkspacePage()) {
    return <main className="session-loading"><p role="alert">The workspace service is temporarily unavailable.</p></main>;
  }
  return <WorkspaceBoundary route="/settings" section="Settings"><WorkspaceSettings /></WorkspaceBoundary>;
}
