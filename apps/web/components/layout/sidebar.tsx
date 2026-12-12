import Link from "next/link";
import { Activity, BarChart3, BookOpen, Boxes, ClipboardCheck, ClipboardList, FileCheck2, FileText, LayoutDashboard, LockKeyhole, LogIn, Network, ScanLine, Settings, ShieldCheck, TriangleAlert } from "lucide-react";

const groups = [
  { label: "Workspace", items: [
    { label: "Overview", icon: LayoutDashboard, href: "/overview" },
    { label: "Applications", icon: Boxes },
    { label: "Scans", icon: ScanLine },
  ] },
  { label: "Security", items: [
    { label: "Crypto inventory", icon: BookOpen },
    { label: "CBOM explorer", icon: FileText },
    { label: "TLS analyzer", icon: Network },
    { label: "Findings", icon: TriangleAlert },
    { label: "Migration Copilot", icon: ClipboardList },
  ] },
  { label: "Governance", items: [
    { label: "Approvals", icon: ClipboardCheck },
    { label: "Signed evidence", icon: FileCheck2 },
    { label: "Evaluations", icon: BarChart3 },
    { label: "Audit & usage", icon: Activity },
  ] },
];

export function SidebarNav({ activeRoute, authenticated = false, scansAvailable = false }: {
  activeRoute: string; authenticated?: boolean; scansAvailable?: boolean;
}) {
  return (
    <nav aria-label="Workspace">
      {groups.map((group) => (
        <div className="nav-group" key={group.label}>
          <p>{group.label}</p>
          <ul>
            {group.items.map(({ label, icon: Icon, href }) => {
              const route = label === "Overview" && !authenticated ? "/demo"
                : href ?? (label === "Applications" && authenticated ? "/applications"
                : label === "Scans" && scansAvailable ? "/scans"
                : label === "Crypto inventory" && scansAvailable ? "/inventory"
                : label === "TLS analyzer" && scansAvailable ? "/tls"
                : label === "Findings" && scansAvailable ? "/findings"
                : label === "Migration Copilot" && scansAvailable ? "/copilot"
                : label === "Approvals" && scansAvailable ? "/approvals"
                : label === "Signed evidence" && scansAvailable ? "/evidence"
                : label === "Evaluations" && scansAvailable ? "/evaluations"
                : label === "Audit & usage" && scansAvailable ? "/audit"
                : label === "CBOM explorer" && scansAvailable ? "/cbom" : undefined);
              return (
              <li key={label}>
                {route ? (
                  <Link className="nav-link" href={route} prefetch={false} aria-current={activeRoute === route ? "page" : undefined}>
                    <Icon aria-hidden="true" size={17} />{label}
                  </Link>
                ) : (
                  <span className="nav-link nav-unavailable" aria-disabled="true">
                    <Icon aria-hidden="true" size={17} />{label}
                    <LockKeyhole className="nav-lock" aria-hidden="true" size={12} />
                    <span className="sr-only"> (unavailable)</span>
                  </span>
                )}
              </li>
            ); })}
          </ul>
        </div>
      ))}
      {authenticated ? <Link className="nav-link service-nav" href="/settings" prefetch={false} aria-current={activeRoute === "/settings" ? "page" : undefined}>
        <Settings aria-hidden="true" size={17} />Settings
      </Link> : <a className="nav-link service-nav" href="/login"><LogIn aria-hidden="true" size={17} />Sign in</a>}
    </nav>
  );
}

export function Sidebar({ activeRoute, workspace, scansAvailable }: { activeRoute: string; workspace?: string; scansAvailable?: boolean }) {
  return (
    <aside className="sidebar" aria-label="Main sidebar">
      <div className="brand">
        <span className="brand-mark"><ShieldCheck aria-hidden="true" size={23} /></span>
        <div><strong>QuantumGuard</strong><span>Security workspace</span></div>
      </div>
      <SidebarNav activeRoute={activeRoute} authenticated={Boolean(workspace)} scansAvailable={scansAvailable} />
      <div className="sidebar-footer">
        <LockKeyhole aria-hidden="true" size={16} />
        <div><strong>{workspace ?? "Demo workspace"}</strong><span>{workspace ? "Active organization" : "Read-only fixtures"}</span></div>
      </div>
    </aside>
  );
}
