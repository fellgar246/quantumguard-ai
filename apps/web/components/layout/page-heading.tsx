import { CalendarDays, FlaskConical } from "lucide-react";
import type { ReactNode } from "react";

export function PageHeading({ title, description, actions }: {
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <div className="page-heading">
      <div><h1>{title}</h1><p>{description}</p></div>
      {actions}
    </div>
  );
}

export function ScopeBar({ workspace, mode, dateTime, dateLabel }: {
  workspace: string; mode: string; dateTime: string; dateLabel: string;
}) {
  return (
    <div className="scope-bar" aria-label="Fixture scope">
      <span><FlaskConical size={17} aria-hidden="true" /><strong>{workspace}</strong><span className="scope-divider" />{mode}</span>
      <span><CalendarDays size={16} aria-hidden="true" /><time dateTime={dateTime}>{dateLabel}</time></span>
    </div>
  );
}
