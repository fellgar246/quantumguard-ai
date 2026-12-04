import type { ReactNode } from "react";
import { ChevronRight, FlaskConical } from "lucide-react";
import { Badge } from "../ui/primitives";
import { Sidebar, SidebarNav } from "./sidebar";
import { MobileNav } from "./mobile-nav";
import { ThemeToggle } from "./theme-toggle";

export function AppShell({ activeRoute, children }: { activeRoute: string; children: ReactNode }) {
  return (
    <div className="shell">
      <a href="#main" className="skip-link">Skip to content</a>
      <Sidebar activeRoute={activeRoute} />
      <div className="workspace">
        <header className="topbar">
          <div className="breadcrumbs">
            <MobileNav><SidebarNav activeRoute={activeRoute} /></MobileNav>
            <span className="breadcrumb-parent">Workspace</span><ChevronRight className="breadcrumb-separator" size={14} aria-hidden="true" />
            <span>Overview</span>
          </div>
          <div className="topbar-actions">
            <Badge className="tone-simulation"><FlaskConical size={14} aria-hidden="true" />Fixture mode</Badge>
            <ThemeToggle />
          </div>
        </header>
        <main id="main" tabIndex={-1} className="content">{children}</main>
      </div>
    </div>
  );
}
