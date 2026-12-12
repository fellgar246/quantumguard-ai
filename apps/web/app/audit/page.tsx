import { AuditEventTimeline } from "../../components/audit/timeline";
import { WorkspaceBoundary } from "../../components/workspace/session";
import { auditOutcomeFilter } from "../../src/audit";
import { scanIdPattern } from "../../src/scans";

export const metadata = { title: "Audit & usage" };

export default async function AuditPage({ searchParams }: PageProps<"/audit">) {
  const { outcome, correlation_id } = await searchParams;
  const initialOutcome = auditOutcomeFilter(outcome);
  const initialCorrelation =
    typeof correlation_id === "string" && scanIdPattern.test(correlation_id)
      ? correlation_id
      : "";
  return (
    <WorkspaceBoundary route="/audit" section="Audit & usage" workspaceLanding="/audit">
      <AuditEventTimeline
        key={`${initialOutcome}/${initialCorrelation}`}
        initialOutcome={initialOutcome}
        initialCorrelation={initialCorrelation}
      />
    </WorkspaceBoundary>
  );
}
