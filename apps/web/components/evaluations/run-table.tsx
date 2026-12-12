"use client";

import { useState } from "react";
import {
  compareEvaluationRuns,
  type EvaluationRunDetail,
  type EvaluationRunPage,
  type EvaluationRunSummary,
  providerModeLabels,
  type ProviderModeFilter,
  runStatusPresentation,
  sanitizeGateDetail,
  type SplitFilter,
} from "../../src/evaluations";
import { utcLabel } from "../../src/scans";
import { PageHeading } from "../layout/page-heading";
import { Badge, Button, Card } from "../ui/primitives";
import { RecordState, useRecord } from "../workspace/records";
import { EvaluationMetricCard } from "./metric-card";

export function EvaluationRunTable({ initialSplit }: { initialSplit: SplitFilter | "" }) {
  const [split, setSplit] = useState<SplitFilter | "">(initialSplit);
  const [mode, setMode] = useState<ProviderModeFilter | "">("");
  const [cursor, setCursor] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const [refreshTick, setRefreshTick] = useState(0);
  const [selectedId, setSelectedId] = useState<string>("");
  const [compareIds, setCompareIds] = useState<string[]>([]);

  const params = new URLSearchParams({ limit: "25" });
  if (split) params.set("split_filter", split);
  if (mode) params.set("provider_mode", mode);
  if (cursor) params.set("cursor", cursor);

  const listResult = useRecord<EvaluationRunPage>(`evaluation-runs?${params.toString()}`, refreshTick);
  const page = listResult?.value;
  const activeRun: EvaluationRunSummary | undefined =
    page?.items.find((item) => item.id === selectedId) ?? page?.items[0];
  const detailResult = useRecord<EvaluationRunDetail>(
    activeRun ? `evaluation-runs/${activeRun.id}` : "",
    refreshTick,
  );
  const detail = activeRun ? detailResult?.value : undefined;

  const comparedRuns = compareIds
    .map((id) => page?.items.find((item) => item.id === id))
    .filter((item): item is EvaluationRunSummary => Boolean(item));
  const comparison =
    comparedRuns.length === 2 ? compareEvaluationRuns(comparedRuns[1], comparedRuns[0]) : undefined;

  function toggleCompare(id: string) {
    setCompareIds((current) => {
      if (current.includes(id)) return current.filter((item) => item !== id);
      return [id, ...current].slice(0, 2);
    });
  }

  return (
    <div className="page-stack">
      <PageHeading
        title="Evaluations"
        description="Read-only view of recorded scanner and governance evaluation runs, denominators, thresholds and gate outcomes. Viewing never launches a run."
        actions={
          <Button onClick={() => setRefreshTick((value) => value + 1)}>
            Refresh
          </Button>
        }
      />

      <div className="metadata-grid">
        <EvaluationMetricCard
          title="Scanner precision"
          metric={activeRun?.scanner_precision}
        />
        <EvaluationMetricCard
          title="Scanner recall"
          metric={activeRun?.scanner_recall}
        />
        <EvaluationMetricCard
          title="Citation grounding"
          metric={activeRun?.citation_grounding}
        />
        <EvaluationMetricCard
          title="Critical gates"
          metric={activeRun?.critical_negative_block_rate}
        />
      </div>

      {comparison ? (
        <Card className="registry-card" aria-live="polite">
          <h2>Run comparison</h2>
          {!comparison.comparable ? (
            <div role="alert" className="callout">
              <p><strong>Incomparable evaluation runs</strong></p>
              <p>
                These runs cannot be compared directly: {comparison.reasons.join(", ")}.
              </p>
            </div>
          ) : (
            <p>
              Passed delta: <strong>{comparison.passedDelta >= 0 ? `+${comparison.passedDelta}` : comparison.passedDelta}</strong>
              {" · "}Failed delta: <strong>{comparison.failedDelta >= 0 ? `+${comparison.failedDelta}` : comparison.failedDelta}</strong>
              {" · "}Critical failures delta: <strong>{comparison.criticalDelta >= 0 ? `+${comparison.criticalDelta}` : comparison.criticalDelta}</strong>
              {comparison.regressed ? " (Regression detected)" : " (No regression)"}
            </p>
          )}
        </Card>
      ) : null}

      <Card className="registry-card">
        <div className="filter-bar">
          <label htmlFor="eval-split-filter">Split</label>
          <select
            id="eval-split-filter"
            value={split}
            onChange={(event) => {
              setSplit(event.target.value as SplitFilter | "");
              setCursor("");
              setHistory([]);
            }}
          >
            <option value="">All splits</option>
            <option value="all">all</option>
            <option value="dev">dev</option>
            <option value="holdout">holdout</option>
          </select>

          <label htmlFor="eval-mode-filter">Provider mode</label>
          <select
            id="eval-mode-filter"
            value={mode}
            onChange={(event) => {
              setMode(event.target.value as ProviderModeFilter | "");
              setCursor("");
              setHistory([]);
            }}
          >
            <option value="">All modes</option>
            <option value="simulated_offline">Simulated offline</option>
            <option value="live_bedrock">Live Bedrock</option>
          </select>
        </div>

        {!page ? (
          <RecordState result={listResult} loading="Loading recorded evaluation runs." />
        ) : page.items.length === 0 ? (
          <p className="empty-state">
            No evaluation runs recorded for this filter. Not run is not a passing gate.
          </p>
        ) : (
          <>
            <div className="table-scroll" role="region" aria-label="Evaluation runs table" tabIndex={0}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Compare</th>
                    <th scope="col">Corpus &amp; version</th>
                    <th scope="col">Split</th>
                    <th scope="col">Mode</th>
                    <th scope="col">Outcome</th>
                    <th scope="col">Cases</th>
                    <th scope="col">Recorded at</th>
                    <th scope="col">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {page.items.map((item) => {
                    const modeInfo = providerModeLabels[item.provider_mode];
                    const statusInfo = runStatusPresentation(item);
                    const checked = compareIds.includes(item.id);
                    return (
                      <tr key={item.id}>
                        <td>
                          <input
                            type="checkbox"
                            aria-label={`Select run ${item.id} for comparison`}
                            checked={checked}
                            onChange={() => toggleCompare(item.id)}
                          />
                        </td>
                        <td>
                          <strong>{item.corpus_id}</strong>
                          <div className="muted"><code>v{item.corpus_version}</code></div>
                        </td>
                        <td><code>{item.split_filter}</code></td>
                        <td>
                          <Badge className={`tone-${modeInfo.tone}`}>{modeInfo.label}</Badge>
                        </td>
                        <td>
                          <Badge className={`tone-${statusInfo.tone}`}>{statusInfo.label}</Badge>
                        </td>
                        <td>
                          {item.passed_cases}/{item.total_cases}
                          {item.critical_failures > 0 ? ` (${item.critical_failures} critical)` : ""}
                        </td>
                        <td><time dateTime={item.recorded_at}>{utcLabel(item.recorded_at)}</time></td>
                        <td>
                          <Button onClick={() => setSelectedId(item.id)}>
                            {activeRun?.id === item.id ? "Inspecting" : "Inspect"}
                          </Button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <nav className="pagination" aria-label="Evaluation runs pagination">
              <span>{page.items.length} run{page.items.length === 1 ? "" : "s"} shown</span>
              <div>
                <Button
                  disabled={history.length === 0}
                  onClick={() => {
                    const prev = history[history.length - 1] ?? "";
                    setHistory((items) => items.slice(0, -1));
                    setCursor(prev);
                  }}
                >
                  Previous
                </Button>
                <Button
                  disabled={!page.next_cursor}
                  onClick={() => {
                    if (!page.next_cursor) return;
                    setHistory((items) => [...items, cursor]);
                    setCursor(page.next_cursor);
                  }}
                >
                  Next
                </Button>
              </div>
            </nav>
          </>
        )}
      </Card>

      {detail ? (
        <>
          <Card className="registry-card" aria-labelledby="safety-gates-heading">
            <h2 id="safety-gates-heading">Safety &amp; quality gate outcomes</h2>
            <div className="table-scroll" role="region" aria-label="Safety and quality gates table" tabIndex={0}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Gate</th>
                    <th scope="col">Status</th>
                    <th scope="col">Measured</th>
                    <th scope="col">Threshold</th>
                    <th scope="col">Sanitized detail</th>
                  </tr>
                </thead>
                <tbody>
                  {detail.report.gates.map((gate) => (
                    <tr key={gate.gate_id}>
                      <td><code>{gate.gate_id}</code></td>
                      <td>
                        <Badge
                          className={
                            gate.status === "passed"
                              ? "tone-success"
                              : gate.status === "failed"
                                ? "tone-critical"
                                : "tone-unknown"
                          }
                        >
                          {gate.status === "passed"
                            ? "Passed"
                            : gate.status === "failed"
                              ? "Failed gate"
                              : "N/A"}
                        </Badge>
                      </td>
                      <td>{gate.measured}</td>
                      <td>{gate.threshold}</td>
                      <td>{sanitizeGateDetail(gate.detail)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>

          <Card className="registry-card">
            <h2>Per-language scanner breakdown</h2>
          <p className="muted">{detail.report.target_note}</p>
          <p className="muted">
            Partial coverage cases: {detail.report.scanner_metrics.partial_cases}
            {" · "}Unsupported cases: {detail.report.scanner_metrics.unsupported_cases}
          </p>
          <div className="table-scroll" role="region" aria-label="Per-language scanner breakdown table" tabIndex={0}>
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Language</th>
                  <th scope="col">TP</th>
                  <th scope="col">FP</th>
                  <th scope="col">FN</th>
                  <th scope="col">TN</th>
                  <th scope="col">Precision</th>
                  <th scope="col">Recall</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(detail.report.scanner_metrics.by_language).map(([lang, counts]) => (
                  <tr key={lang}>
                    <td><code>{lang}</code></td>
                    <td>{counts.tp}</td>
                    <td>{counts.fp}</td>
                    <td>{counts.fn}</td>
                    <td>{counts.tn}</td>
                    <td>{counts.precision.display}</td>
                    <td>{counts.recall.display}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          </Card>
        </>
      ) : null}
    </div>
  );
}
