import { ScanLine } from "lucide-react";
import { AppShell } from "../../components/layout/app-shell";
import { PageHeading, ScopeBar } from "../../components/layout/page-heading";
import { ApiReadiness } from "../../components/overview/api-readiness";
import { EvidenceTable } from "../../components/overview/evidence-table";
import { ReadinessChart } from "../../components/overview/readiness-chart";
import { RiskDistribution } from "../../components/overview/risk-distribution";
import { Summary } from "../../components/overview/summary";
import { Button } from "../../components/ui/primitives";
import { fixtureSnapshot } from "../../src/fixtures";

export const metadata = { title: "Security overview demo" };

export default function OverviewDemo() {
  return (
    <AppShell activeRoute="/demo">
      <PageHeading title="Security overview" description="Review cryptographic readiness, coverage, and priority evidence."
        actions={<Button disabled className="scan-button"><ScanLine size={16} aria-hidden="true" />Run scan<span className="sr-only"> unavailable in fixture mode</span></Button>} />
      <ScopeBar workspace="Demo workspace" mode="Synthetic data" dateTime={fixtureSnapshot.date} dateLabel="01 Dec 2026 UTC" />
      <Summary />
      <div className="chart-grid">
        <ReadinessChart />
        <RiskDistribution />
      </div>
      <EvidenceTable />
      <ApiReadiness />
    </AppShell>
  );
}
