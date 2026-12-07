"use client";

import Link from "next/link";
import { useRef, useState, type ReactNode } from "react";
import { assetIdPattern, assetLabels, type InventoryItem, type Scan, type ScanSummary, scanLabels, utcLabel } from "../../src/scans";
import type { Application } from "../../src/workspace";
import { PageHeading } from "../layout/page-heading";
import { ScanCoverage } from "../scans/coverage";
import { Button, Select } from "../ui/primitives";
import { RecordState, RegistryCard, usePagedRecord, useRecord } from "../workspace/records";
import { useWorkspace } from "../workspace/session";
import { AssetEvidence, usageLabel } from "./evidence";

export function InventoryView({ initialApplication, initialScan }: { initialApplication: string; initialScan: string }) {
  const session = useWorkspace();
  return <div className="scan-stack inventory-view">
    <PageHeading title="Crypto inventory" description={session.active.name} />
    {session.active.role === "viewer"
      ? <p role="alert" className="registry-error">Inventory access requires an administrator or analyst.</p>
      : <InventoryScope key={session.active.organization_id} initialApplication={initialApplication} initialScan={initialScan} />}
  </div>;
}

function InventoryScope({ initialApplication, initialScan }: { initialApplication: string; initialScan: string }) {
  const [selection, setSelection] = useState({ application: initialApplication, scan: initialScan });
  const applications = usePagedRecord<Application>("applications", 0, { label: "Application pages" });
  const choices = applications.result?.value?.items;
  return <RegistryCard title="Inventory scope">
    {choices ? <>
      <div className="scan-filters"><label>Application<Select value={selection.application}
        onChange={(event) => setSelection({ application: event.target.value, scan: "" })}>
        <option value="">Select an application</option>
        {selection.application && !choices.some(({ id }) => id === selection.application) &&
          <option value={selection.application}>Selected application</option>}
        {choices.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
      </Select></label></div>
      {!choices.length && <p role="status">No registered applications on this page.</p>}
      {applications.controls}
    </> : <RecordState result={applications.result} loading="Loading applications." />}
    {selection.application && <ApplicationInventory key={selection.application}
      application={selection.application} initialScan={selection.scan} />}
  </RegistryCard>;
}

function ApplicationInventory({ application, initialScan }: { application: string; initialScan: string }) {
  const record = useRecord<Application>(`applications/${application}`, 0);
  if (!record?.value) return <RecordState result={record} loading="Checking the selected application." />;
  return <InventoryScanPicker application={record.value.id} initialScan={initialScan} />;
}

function InventoryScanPicker({ application, initialScan }: { application: string; initialScan: string }) {
  const [scan, setScan] = useState(initialScan);
  const scans = usePagedRecord<ScanSummary>(`scans?${new URLSearchParams({ application_id: application })}`, 0,
    { label: "Scan pages" });
  const choices = scans.result?.value?.items.filter((item) => item.status === "completed" || item.status === "partial");
  return <>
    {choices ? <>
      <div className="scan-filters"><label>Scan<Select value={scan} onChange={(event) => setScan(event.target.value)}>
        <option value="">Select a published scan</option>
        {scan && !choices.some(({ id }) => id === scan) && <option value={scan}>Selected scan</option>}
        {choices.map((item) => <option key={item.id} value={item.id}>
          {scanLabels[item.status]} · {utcLabel(item.finished_at ?? item.queued_at)} · {item.id.slice(0, 8)}
          {item.evidence_status === "expired" ? " · Evidence expired" : ""}
        </option>)}
      </Select></label></div>
      {!choices.length && <p role="status">No published scans on this page.</p>}
      {scans.controls}
    </> : <RecordState result={scans.result} loading="Loading scans." />}
    {scan && <SelectedScan key={scan} application={application} scanId={scan} />}
  </>;
}

function SelectedScan({ application, scanId }: { application: string; scanId: string }) {
  const record = useRecord<Scan>(`scans/${scanId}`, 0);
  const scan = record?.value;
  if (!scan) return <RecordState result={record} loading="Checking the selected scan." />;
  if (scan.scope.application_id !== application) {
    return <p className="registry-error" role="alert">The requested scan was not found for this application.</p>;
  }
  if (scan.evidence_status === "expired") return <p role="status">The evidence retention period has ended.</p>;
  if (!scan.report || scan.evidence_status !== "available") return <p role="status">This scan has no published evidence.</p>;
  return <div className="scan-stack">
    <div className="inventory-snapshot">
      <p><strong>{scanLabels[scan.status]} scan</strong> · <code>{scan.scope.snapshot}</code></p>
      <Link href={`/scans/${scan.id}`} prefetch={false}>Scan details</Link>
    </div>
    <ScanCoverage report={scan.report} />
    <InventoryResults scan={scan} report={scan.report} />
  </div>;
}

function InventoryResults({ scan, report }: { scan: Scan; report: NonNullable<Scan["report"]> }) {
  const [assetType, setAssetType] = useState("");
  return <RegistryCard title="Assets">
    <div className="scan-filters"><label>Asset type<Select value={assetType} onChange={(event) => setAssetType(event.target.value)}>
      <option value="">All asset types</option>
      {Object.entries(assetLabels).map(([type, label]) => <option key={type} value={type}>{label}</option>)}
    </Select></label></div>
    <PagedAssets key={assetType} scan={scan} report={report} assetType={assetType} />
  </RegistryCard>;
}

function PagedAssets({ scan, report, assetType }: { scan: Scan; report: NonNullable<Scan["report"]>; assetType: string }) {
  const query = new URLSearchParams({ scan_id: scan.id, limit: "10" });
  if (assetType) query.set("asset_type", assetType);
  const inventory = usePagedRecord<InventoryItem>(`applications/${scan.scope.application_id}/inventory?${query}`, 0,
    { label: "Asset pages" });
  const items = inventory.result?.value?.items;
  if (inventory.result?.errorStatus === 410) return <p role="status">The evidence retention period has ended.</p>;
  if (!items) return <RecordState result={inventory.result} loading="Loading assets." />;
  if (!items.length) return <><p role="status">No assets match this selection.</p>{inventory.controls}</>;
  return <AssetPage key={inventory.cursor ?? "first"} items={items} scanId={scan.id} report={report} controls={inventory.controls} />;
}

function AssetPage({ items, scanId, report, controls }: {
  items: InventoryItem[]; scanId: string; report: NonNullable<Scan["report"]>; controls: ReactNode;
}) {
  const [asset, setAsset] = useState<InventoryItem>();
  const trigger = useRef<HTMLButtonElement>(null);
  return <>
    <div className="table-scroll" role="region" aria-label="Inventory assets" tabIndex={0}>
      <table className="data-table"><caption className="sr-only">Assets in the selected scan</caption>
        <thead><tr><th scope="col">Asset</th><th scope="col">Type</th><th scope="col">Recorded use</th>
          <th scope="col">Sources</th><th scope="col">Observations</th><th scope="col">Detail</th></tr></thead>
        <tbody>{items.map((item) => <tr key={item.asset_id}>
          <th scope="row">{item.label}</th><td>{assetLabels[item.asset_type]}</td>
          <td>{item.usage_levels.map(usageLabel).join(" · ")}</td><td>{item.source_count}</td><td>{item.usage_count}</td>
          <td>{assetIdPattern.test(item.asset_id) && <Button aria-label={`View evidence for ${item.label}`}
            aria-expanded={asset?.asset_id === item.asset_id} onClick={(event) => {
              trigger.current = event.currentTarget;
              setAsset(item);
            }}>View evidence</Button>}</td>
        </tr>)}</tbody>
      </table>
    </div>
    {controls}
    {asset && <AssetEvidence key={asset.asset_id} scanId={scanId} asset={asset} report={report} onClose={() => {
      setAsset(undefined);
      trigger.current?.focus();
    }} />}
  </>;
}
