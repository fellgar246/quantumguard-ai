import type { ReactNode } from "react";
import { StatusBadge } from "./status-badge";
import type { Status } from "../../src/status";

export function AsyncBoundary({ status, message, children }: {
  status: Status;
  message: string;
  children?: ReactNode;
}) {
  return (
    <div className="async-state" role={status === "failed" ? "alert" : "status"}>
      <StatusBadge status={status} /> <span>{message}</span>
      {children}
    </div>
  );
}
