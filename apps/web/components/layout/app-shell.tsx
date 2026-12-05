import type { ReactNode } from "react";
import { ChevronRight, FlaskConical } from "lucide-react";
import { Badge } from "../ui/primitives";
import { Sidebar, SidebarNav } from "./sidebar";
import { MobileNav } from "./mobile-nav";
import { ThemeToggle } from "./theme-toggle";

export function AppShell({ activeRoute, children, workspace, section = "Overview", controls, scansAvailable }: {
  activeRoute: string; children: ReactNode; workspace?: string; section?: string; controls?: ReactNode; scansAvailable?: boolean;
}) {
  return (
    <div className="shell">
      <a href="#main" className="skip-link">Skip to content</a>
      <Sidebar activeRoute={activeRoute} workspace={workspace} scansAvailable={scansAvailable} />
      <div className="workspace">
        <header className={`topbar${workspace ? " topbar-authenticated" : ""}`}>
          <div className="breadcrumbs">
            <MobileNav><SidebarNav activeRoute={activeRoute} authenticated={Boolean(workspace)} scansAvailable={scansAvailable} /></MobileNav>
            <span className="breadcrumb-parent">Workspace</span><ChevronRight className="breadcrumb-separator" size={14} aria-hidden="true" />
            <span>{section}</span>
          </div>
          <div className="topbar-actions">
            {workspace ? controls : <Badge className="tone-simulation"><FlaskConical size={14} aria-hidden="true" />Fixture mode</Badge>}
            <ThemeToggle />
          </div>
        </header>
        <main id="main" tabIndex={-1} className="content">{children}</main>
      </div>
    </div>
  );
}
