"use client";

import { Area, AreaChart, CartesianGrid, ResponsiveContainer, XAxis, YAxis } from "recharts";
import { readinessTrend } from "../../src/fixtures";
import { Card } from "../ui/primitives";

export function ReadinessChart() {
  return (
    <Card className="chart-card" aria-labelledby="trend-heading">
      <div className="panel-heading">
        <div><h2 id="trend-heading">Readiness over time</h2><p>Fixture scores on a 100-point scale</p></div>
        <span className="period">Jul–Dec 2026</span>
      </div>
      <div className="readiness-chart" aria-hidden="true">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={readinessTrend} margin={{ top: 8, right: 12, left: 0, bottom: 0 }} accessibilityLayer={false}>
            <defs>
              <linearGradient id="readiness-fill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--chart-line)" stopOpacity={0.17} />
                <stop offset="100%" stopColor="var(--chart-line)" stopOpacity={0.01} />
              </linearGradient>
            </defs>
            <CartesianGrid vertical={false} stroke="var(--chart-grid)" />
            <XAxis dataKey="month" axisLine={false} tickLine={false} tickMargin={10} tick={{ fill: "var(--muted-foreground)", fontSize: 12 }} />
            <YAxis domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} width={30} axisLine={false} tickLine={false} tick={{ fill: "var(--muted-foreground)", fontSize: 12 }} />
            <Area type="monotone" dataKey="score" stroke="var(--chart-line)" strokeWidth={2.5} fill="url(#readiness-fill)" isAnimationActive={false} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <details className="chart-data">
        <summary>View trend data</summary>
        <table>
          <caption className="sr-only">Fixture readiness scores by month, out of 100</caption>
          <thead><tr><th scope="col">Month</th><th scope="col">Score</th></tr></thead>
          <tbody>{readinessTrend.map(({ month, score }) => <tr key={month}><th scope="row">{month} 2026</th><td>{score}</td></tr>)}</tbody>
        </table>
      </details>
    </Card>
  );
}
