import { Boxes, Gauge, ScanLine, TriangleAlert } from "lucide-react";
import { Card } from "../ui/primitives";
import { fixtureSnapshot, readinessTrend, riskDistribution } from "../../src/fixtures";

export function Summary() {
  const readiness = readinessTrend.at(-1)?.score;
  const coverage = Math.round(100 * fixtureSnapshot.covered / fixtureSnapshot.eligible);
  const critical = riskDistribution.find((group) => group.severity === "critical")?.count;
  const metrics = [
    { title: "Applications", value: fixtureSnapshot.applications, note: "In the fixture workspace", icon: Boxes, tone: "information" },
    { title: "Readiness score", value: readiness ?? "—", unit: "/ 100", note: "Fixture assessment", icon: Gauge, tone: "success" },
    { title: "Evidence coverage", value: coverage, unit: "%", note: `${fixtureSnapshot.covered} of ${fixtureSnapshot.eligible} eligible assets`, icon: ScanLine, tone: "information" },
    { title: "Critical findings", value: critical ?? "—", note: "In the example inventory", icon: TriangleAlert, tone: "critical" },
  ];
  return (
    <div className="metric-grid" aria-label="Fixture metrics">
      {metrics.map(({ title, value, unit, note, icon: Icon, tone }) => (
        <Card className="metric-card" key={title}>
          <div className="metric-heading"><h2>{title}</h2><span className={`metric-icon tone-${tone}`}><Icon size={18} aria-hidden="true" /></span></div>
          <p className="metric-value">{value}{unit ? <span>{unit}</span> : null}</p>
          <p className="muted-text">{note}</p>
        </Card>
      ))}
    </div>
  );
}
