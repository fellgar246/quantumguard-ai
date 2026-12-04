import Link from "next/link";
import { BookOpen, Boxes, ClipboardCheck, FileText, LayoutDashboard, LockKeyhole, Network, ScanLine, ShieldCheck, TriangleAlert } from "lucide-react";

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
  ] },
  { label: "Governance", items: [
    { label: "Approvals", icon: ClipboardCheck },
  ] },
];

export function SidebarNav({ activeRoute }: { activeRoute: string }) {
  return (
    <nav aria-label="Workspace">
      {groups.map((group) => (
        <div className="nav-group" key={group.label}>
          <p>{group.label}</p>
          <ul>
            {group.items.map(({ label, icon: Icon, href }) => (
              <li key={label}>
                {href ? (
                  <Link className="nav-link" href={href} aria-current={activeRoute === href ? "page" : undefined}>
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
            ))}
          </ul>
        </div>
      ))}
    </nav>
  );
}

export function Sidebar({ activeRoute }: { activeRoute: string }) {
  return (
    <aside className="sidebar" aria-label="Main sidebar">
      <div className="brand">
        <span className="brand-mark"><ShieldCheck aria-hidden="true" size={23} /></span>
        <div><strong>QuantumGuard</strong><span>Security workspace</span></div>
      </div>
      <SidebarNav activeRoute={activeRoute} />
      <div className="sidebar-footer">
        <LockKeyhole aria-hidden="true" size={16} />
        <div><strong>Demo workspace</strong><span>Read-only fixtures</span></div>
      </div>
    </aside>
  );
}
