"use client";

import { useEffect, useRef, useState } from "react";
import { type CBOMComparison, type CBOMCoverage, type CBOMVersion, sameProfile, versionFilters, versionPageSize } from "../../src/cbom";
import { scanLabels, utcLabel } from "../../src/scans";
import { Button, Select } from "../ui/primitives";
import { RecordState, RegistryCard, usePagedRecord, useRecord } from "../workspace/records";
import { PagedTable } from "./contents";

const reasons: Record<string, string> = {
  target_partial: "The target scan ended with partial coverage.",
  increased_limitations: "The target reported more coverage limitations.",
  detector_changed: "The scanner version or configuration changed.",
  scope_unverified: "Equivalent coverage has not been verified.",
};
const changeLabel = { added: "Added", modified: "Modified", not_observed: "Not observed" };

export function CBOMCompare({ target }: { target: CBOMVersion }) {
  const [baseline, setBaseline] = useState<CBOMVersion>();
  const [compared, setCompared] = useState<CBOMVersion>();
  const [revision, setRevision] = useState(0);
  const selector = useRef<HTMLSelectElement>(null);
  const versions = usePagedRecord<CBOMVersion>(
    `cboms?${versionFilters(target.application_id, target.repository_id)}&limit=${versionPageSize}`, 0, { label: "Baseline version pages" },
  );
  const currentPage = versions.result?.value;
  const compatible = currentPage?.items.filter((version) => version.id !== target.id && sameProfile(version, target)) ?? [];
  const options = baseline && !compatible.some(({ id }) => id === baseline.id) ? [baseline, ...compatible] : compatible;

  return <RegistryCard title="Compare versions">
    <form className="scan-filters" onSubmit={(event) => {
      event.preventDefault();
      if (baseline) { setCompared(baseline); setRevision((count) => count + 1); }
    }}>
      <label>Baseline version<Select ref={selector} value={baseline?.id ?? ""} disabled={!options.length} onChange={(event) => {
        setBaseline(options.find(({ id }) => id === event.target.value));
        setCompared(undefined);
      }}>
        <option value="">Select a compatible version</option>
        {options.map((version) => <option key={version.id} value={version.id}>
          {version.id.slice(0, 8)} · {scanLabels[version.coverage.status]} · {utcLabel(version.published_at)}
        </option>)}
      </Select></label>
      <Button type="submit" disabled={!baseline}>Compare versions</Button>
    </form>
    {baseline && <p className="cbom-snapshot">Baseline snapshot <code>{baseline.provenance.snapshot}</code></p>}
    {!currentPage ? <RecordState result={versions.result} loading="Loading baseline versions." /> :
      !compatible.length && <p role="status">No compatible baseline versions on this page.</p>}
    {versions.controls}
    {compared && <ComparisonResult key={`${compared.id}/${revision}`} from={compared.id} to={target.id}
      restoreFocus={() => selector.current?.focus()} />}
  </RegistryCard>;
}

function ComparisonResult({ from, to, restoreFocus }: { from: string; to: string; restoreFocus: () => void }) {
  const result = useRecord<CBOMComparison>(`cboms/diff?${new URLSearchParams({ from_id: from, to_id: to })}`, 0);
  const heading = useRef<HTMLHeadingElement>(null);
  const settled = Boolean(result?.value || result?.error);
  useEffect(() => { if (settled) heading.current?.focus(); }, [settled]);

  return <section className="cbom-comparison" aria-labelledby="cbom-comparison-result">
    <h3 id="cbom-comparison-result" ref={heading} tabIndex={-1}>Comparison results</h3>
    {!result?.value ? <RecordState result={result} loading="Comparing CBOM versions." /> : <>
      <section aria-labelledby="cbom-coverage-heading">
        <h4 id="cbom-coverage-heading">Coverage comparison</h4>
        <p role="status"><strong>{result.value.coverage.assessment === "regressed" ? "Coverage decreased" : "Coverage equivalence unverified"}</strong></p>
        <ul className="cbom-reasons">{result.value.coverage.reasons.map((reason) =>
          <li key={reason}>{reasons[reason] ?? reason.replaceAll("_", " ")}</li>)}</ul>
        <div className="cbom-coverage-grid">
          <CoverageSnapshot title="Baseline coverage" value={result.value.coverage.before} />
          <CoverageSnapshot title="Target coverage" value={result.value.coverage.after} />
        </div>
      </section>
      <AssetChanges changes={result.value.changes} />
    </>}
    <Button onClick={restoreFocus}>Back to baseline selector</Button>
  </section>;
}

function CoverageSnapshot({ title, value }: { title: string; value: CBOMCoverage }) {
  const rows = value.language_coverage.filter((row) => row.files_eligible || row.files_skipped || row.limited_files);
  return <div className="cbom-coverage-panel">
    <h5>{title}</h5>
    <p>{scanLabels[value.status]} · {value.coverage.files_analyzed} of {value.coverage.files_eligible} files analyzed</p>
    <p>{value.coverage.files_skipped} {value.coverage.files_skipped === 1 ? "file" : "files"} skipped</p>
    {value.warnings.length > 0 && <ul aria-label={`${title} warnings`} className="cbom-reasons">
      {value.warnings.map(({ code, count }, index) => <li key={`${code}/${index}`}>{code.replaceAll("_", " ")} ({count})</li>)}
    </ul>}
    {rows.length > 0 && <details className="registry-disclosure">
      <summary>Coverage by format</summary>
      <ul className="cbom-reasons">{rows.map((row) => <li key={row.language}>
        {row.language.replaceAll("_", " ")}: {row.files_analyzed} analyzed, {row.files_skipped} skipped, {row.limited_files} limited
      </li>)}</ul>
    </details>}
  </div>;
}

function AssetChanges({ changes }: { changes: CBOMComparison["changes"] }) {
  return <section aria-labelledby="cbom-changes-heading">
    <h4 id="cbom-changes-heading">Observed asset changes</h4>
    {changes.some(({ change }) => change === "not_observed") &&
      <p>Assets marked Not observed require comparable coverage before a removal can be confirmed.</p>}
    {changes.length ? <PagedTable rows={changes} label="Observed asset changes" pageSize={25}
      headers={["Change", "Asset", "BOM reference"]} renderRow={(change) => <tr key={change.bom_ref}>
          <td>{changeLabel[change.change]}</td><td>{change.after?.name ?? change.before?.name ?? "Unnamed asset"}</td>
          <td><code>{change.bom_ref}</code></td>
        </tr>} /> : <p role="status">No observed asset changes.</p>}
  </section>;
}
