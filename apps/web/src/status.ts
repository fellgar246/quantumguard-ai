export const statusPresentation = {
  loading: { label: "Checking API", tone: "information" },
  refreshing: { label: "Refreshing", tone: "information" },
  ready: { label: "API ready", tone: "success" },
  failed: { label: "API unavailable", tone: "critical" },
  empty: { label: "No results", tone: "unknown" },
  partial: { label: "Partial", tone: "medium" },
  unsupported: { label: "Unsupported", tone: "unknown" },
  insufficient: { label: "Insufficient evidence", tone: "unknown" },
  unknown: { label: "Unknown", tone: "unknown" },
  stale: { label: "Stale", tone: "medium" },
  simulated: { label: "Simulated", tone: "simulation" },
  disabled: { label: "Unavailable", tone: "unknown" },
  denied: { label: "Access denied", tone: "critical" },
  cancelled: { label: "Cancelled", tone: "unknown" },
} as const;

export type Status = keyof typeof statusPresentation;

export function describeStatus(status: unknown) {
  if (typeof status !== "string" || !Object.hasOwn(statusPresentation, status)) {
    return statusPresentation.unknown;
  }
  return statusPresentation[status as Status];
}
