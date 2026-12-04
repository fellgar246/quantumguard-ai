import { fixtureEvidence, riskDistribution } from "../../src/fixtures";
import { Card } from "../ui/primitives";

export function RiskDistribution() {
  const total = fixtureEvidence.length;
  return (
    <Card className="risk-card" aria-labelledby="risk-heading">
      <div className="panel-heading">
        <div><h2 id="risk-heading">Findings by severity</h2><p>{total} evidence records in this fixture</p></div>
      </div>
      <div className="risk-strip" aria-hidden="true">
        {riskDistribution.map(({ severity, count }) => <span key={severity} className={`risk-fill risk-${severity}`} style={{ flex: count }} />)}
      </div>
      <ul className="risk-list">
        {riskDistribution.map(({ severity, count }) => (
          <li key={severity}>
            <span><span className={`risk-dot risk-${severity}`} aria-hidden="true" />{severity}</span>
            <span className="risk-count">{count}</span>
          </li>
        ))}
      </ul>
    </Card>
  );
}
