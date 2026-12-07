"use client";

import { useEffect, useRef, useState } from "react";
import { assetIdPattern, assetLabels, type InventoryItem, type Observation, type Scan } from "../../src/scans";
import { ScanCoverage } from "./coverage";
import { Select } from "../ui/primitives";
import { RecordState, RegistryCard, usePagedRecord } from "../workspace/records";

export function ScanResults({ scan, initialAsset = "" }: { scan: Scan; initialAsset?: string }) {
  const report = scan.report;
  const [asset, setAsset] = useState(initialAsset);
  const [assetType, setAssetType] = useState("");
  const evidencePanel = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (initialAsset) evidencePanel.current?.focus();
  }, [initialAsset]);
  const query = new URLSearchParams({ scan_id: scan.id });
  if (assetType) query.set("asset_type", assetType);
  const inventory = usePagedRecord<InventoryItem>(`applications/${scan.scope.application_id}/inventory?${query}`, 0);
  const evidence = usePagedRecord<Observation>(`scans/${scan.id}/evidence${asset ? `?asset_id=${encodeURIComponent(asset)}` : ""}`, 0);
  const expired = inventory.result?.errorStatus === 410 || evidence.result?.errorStatus === 410;
  if (!report || expired) {
    return <RegistryCard title="Results"><p role="status">The evidence retention period has ended.</p></RegistryCard>;
  }
  return <div className="scan-stack">
    <ScanCoverage report={report} />
    <RegistryCard title="Crypto inventory">
      <div className="scan-filters"><label>Asset type<Select value={assetType} onChange={(event) => {
        inventory.reset(); setAssetType(event.target.value);
      }}>
        <option value="">All asset types</option>
        {Object.entries(assetLabels).map(([type, label]) => <option key={type} value={type}>{label}</option>)}
      </Select></label></div>
      {!inventory.result?.value ? <RecordState result={inventory.result} loading="Loading inventory." /> :
        inventory.result.value.items.length ? <ul className="registry-list">
          {inventory.result.value.items.map((item) => <li key={item.asset_id}>
            <div><strong>{item.label}</strong><span>{assetLabels[item.asset_type]} · {item.source_count} {item.source_count === 1 ? "source" : "sources"} · {item.usage_count} {item.usage_count === 1 ? "observation" : "observations"}</span></div>
            {assetIdPattern.test(item.asset_id) && <a href="#scan-evidence" onClick={() => {
              evidence.reset(); setAsset(item.asset_id);
            }}>Evidence for {item.label}</a>}
          </li>)}
        </ul> : <p role="status">No assets match this filter.</p>}
      {inventory.controls}
    </RegistryCard>
    <div id="scan-evidence" tabIndex={-1} ref={evidencePanel}><RegistryCard title="Evidence">
      {asset && <div className="scan-filters"><p>Asset <code>{asset}</code></p>
        <button type="button" className="button" onClick={() => { evidence.reset(); setAsset(""); }}>Show all evidence</button>
      </div>}
      {!evidence.result?.value ? <RecordState result={evidence.result} loading="Loading evidence." /> :
        evidence.result.value.items.length ? <ul className="registry-list" aria-label="Evidence observations">
          {evidence.result.value.items.map(({ id, observation }) => <li key={id}><div>
            <strong>{observation.algorithm_id ?? observation.library_id ?? observation.protocol ?? assetLabels[observation.asset_type]}</strong>
            <span>{observation.usage_level.replaceAll("_", " ")} · {observation.confidence} confidence</span>
            <code>{observation.path}</code>
            <span>{observation.line_start === observation.line_end
              ? `Line ${observation.line_start}` : `Lines ${observation.line_start}–${observation.line_end}`} · {observation.rule_id}</span>
          </div></li>)}
        </ul> : <p role="status">No observations match this filter.</p>}
      {evidence.controls}
    </RegistryCard></div>
  </div>;
}
