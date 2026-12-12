"use client";

import { type RateMetric, rateTone } from "../../src/evaluations";
import { Badge, Card } from "../ui/primitives";

export function EvaluationMetricCard({
  title,
  metric,
  subtitle,
}: {
  title: string;
  metric: RateMetric | undefined;
  subtitle?: string;
}) {
  const tone = rateTone(metric);
  const display = !metric ? "Not run" : metric.display;
  const denominatorText = !metric
    ? "No recorded run"
    : metric.status === "not_applicable"
      ? "0 evaluable cases (N/A)"
      : `${metric.numerator} / ${metric.denominator} cases`;
  const thresholdText =
    metric?.threshold != null ? `Target >= ${(metric.threshold * 100).toFixed(0)}%` : "Informational";

  return (
    <Card className="registry-card">
      <div className="stack-row">
        <strong>{title}</strong>
        <Badge className={`tone-${tone}`}>{display}</Badge>
      </div>
      <p className="muted">{denominatorText} · {thresholdText}</p>
      {subtitle ? <p className="muted">{subtitle}</p> : null}
    </Card>
  );
}
