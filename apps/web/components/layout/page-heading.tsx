import { CalendarDays, FlaskConical } from "lucide-react";
import type { ReactNode, Ref } from "react";

export function PageHeading({ title, description, actions, headingRef }: {
  title: string;
  description: string;
  actions?: ReactNode;
  headingRef?: Ref<HTMLHeadingElement>;
}) {
  return (
    <div className="page-heading">
      <div><h1 ref={headingRef} tabIndex={headingRef ? -1 : undefined}>{title}</h1><p>{description}</p></div>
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
