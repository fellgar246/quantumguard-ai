"use client";

import { useEffect, useRef } from "react";
import { assetLabels, type InventoryItem, type Observation, type Scan, utcLabel } from "../../src/scans";
import { Button, Card } from "../ui/primitives";
import { RecordState, usePagedRecord } from "../workspace/records";

const useLabels: Record<string, string> = {
  observed_call: "Observed call", declared_dependency: "Declared dependency", imported: "Imported", configured: "Configured",
};

export function usageLabel(value: string) {
  return Object.hasOwn(useLabels, value) ? useLabels[value] : "Unknown use";
}

export function AssetEvidence({ scanId, asset, report, onClose }: {
  scanId: string; asset: InventoryItem; report: NonNullable<Scan["report"]>; onClose: () => void;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  const query = new URLSearchParams({ asset_id: asset.asset_id });
  const evidence = usePagedRecord<Observation>(`scans/${scanId}/evidence?${query}`, 0, { label: "Evidence pages" });
  const items = evidence.result?.value?.items;
  const expired = evidence.result?.errorStatus === 410;
  useEffect(() => { heading.current?.focus(); }, []);

  return <Card className="registry-card inventory-evidence" aria-labelledby="inventory-evidence-heading">
    <div className="panel-heading"><h2 id="inventory-evidence-heading" tabIndex={-1} ref={heading}>Evidence for {asset.label}</h2>
      <Button onClick={onClose}>Close evidence</Button></div>
    {expired ? <p role="status">The evidence retention period has ended.</p> : <>
      <dl className="evidence-details">
        <div><dt>Normalized asset ID</dt><dd><code>{asset.asset_id}</code></dd></div>
        <div><dt>Scanner version</dt><dd>{report.scanner_version}</dd></div>
        <div><dt>Registry version</dt><dd>{report.registry_version}</dd></div>
        <div><dt>Registry digest</dt><dd><code>{report.registry_digest}</code></dd></div>
      </dl>
      {!items ? <RecordState result={evidence.result} loading="Loading evidence for this asset." /> : items.length ?
        <ul className="inventory-observations" aria-label="Asset observations">
          {items.map(({ id, observation }) => <li key={id}><ObservationDetails observation={observation} /></li>)}
        </ul> : <p role="status">No observations for this asset.</p>}
      {evidence.controls}
    </>}
  </Card>;
}

function ObservationDetails({ observation }: { observation: Observation["observation"] }) {
  const source = /^source\/[a-f0-9]{64}\.[a-z0-9]{1,8}$/.test(observation.path) ? observation.path : null;
  const lines = observation.line_start === observation.line_end ? `Line ${observation.line_start}`
    : `Lines ${observation.line_start}–${observation.line_end}`;
  const certificate = observation.certificate;
  return <>
    <h3>{usageLabel(observation.usage_level)}</h3>
    <dl className="evidence-details">
      <div><dt>Asset</dt><dd>{observation.algorithm_id ?? observation.library_id ?? observation.protocol ?? assetLabels[observation.asset_type]}</dd></div>
      {observation.parameter_set && <div><dt>Parameter set</dt><dd>{observation.parameter_set}</dd></div>}
      {observation.key_size_bits !== null && <div><dt>Key size</dt><dd>{observation.key_size_bits} bits</dd></div>}
      <div><dt>Purpose</dt><dd>{observation.purpose.replaceAll("_", " ")}</dd></div>
      {observation.operation !== "unknown" && <div><dt>Operation</dt><dd>{observation.operation.replaceAll("_", " ")}</dd></div>}
      <div><dt>Detection</dt><dd>{observation.detection_method} · {observation.language}</dd></div>
      <div><dt>Confidence</dt><dd>{observation.confidence}</dd></div>
      <div><dt>Redacted source reference</dt><dd>{source ? <><code>{source}</code><br />{lines}</> : "Unavailable"}</dd></div>
      <div><dt>Discovery rule</dt><dd><code>{observation.rule_id}</code></dd></div>
      <div><dt>Evidence digest</dt><dd><code>{observation.evidence_hash}</code></dd></div>
      {certificate && <>
        <div><dt>Public key algorithm</dt><dd>{certificate.public_key_algorithm}</dd></div>
        <div><dt>Signature algorithm</dt><dd>{certificate.signature_algorithm}</dd></div>
        <div><dt>Certificate validity</dt><dd>{utcLabel(certificate.not_before)} to {utcLabel(certificate.not_after)}</dd></div>
      </>}
    </dl>
  </>;
}
