import type { ReactNode } from "react";
import { validateWorkspacePage } from "../../src/require-workspace";

export default async function ApplicationsLayout({ children }: { children: ReactNode }) {
  return await validateWorkspacePage() ? children :
    <main className="session-loading"><p role="alert">The workspace service is temporarily unavailable.</p></main>;
}
