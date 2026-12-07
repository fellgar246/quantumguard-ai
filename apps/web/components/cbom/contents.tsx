"use client";

import { type ReactNode, type Ref, useState } from "react";
import type { CBOMDocument } from "../../src/cbom";
import { Button } from "../ui/primitives";

export function PagedTable<T>({ rows, label, headers, renderRow, pageSize = 20 }: {
  rows: T[]; label: string; headers: string[]; renderRow: (row: T) => ReactNode; pageSize?: number;
}) {
  const [page, setPage] = useState(0);
  const first = page * pageSize;
  return <>
    <div className="table-scroll cbom-change-table" role="region" aria-label={label} tabIndex={0}>
      <table aria-label={label}>
        <thead><tr>{headers.map((header) => <th key={header} scope="col">{header}</th>)}</tr></thead>
        <tbody>{rows.slice(first, first + pageSize).map(renderRow)}</tbody>
      </table>
    </div>
    {rows.length > pageSize && <nav className="pagination" aria-label={`${label} pages`}>
      <span aria-live="polite">{first + 1}–{Math.min(first + pageSize, rows.length)} of {rows.length}</span>
      <div><Button disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</Button>
        <Button disabled={first + pageSize >= rows.length} onClick={() => setPage(page + 1)}>Next</Button></div>
    </nav>}
  </>;
}

export function CBOMContents({ document, headingRef }: { document: CBOMDocument; headingRef: Ref<HTMLHeadingElement> }) {
  const assets = document.components ?? [];
  const relationships = (document.dependencies ?? []).flatMap(({ ref, dependsOn, provides }) => [
    ...(dependsOn ?? []).map((target) => ({ ref, relation: "Depends on", target })),
    ...(provides ?? []).map((target) => ({ ref, relation: "Provides", target })),
  ]);

  return <section className="cbom-comparison" aria-labelledby="cbom-artifact-heading">
    <h3 id="cbom-artifact-heading" ref={headingRef} tabIndex={-1}>CBOM contents</h3>
    <section aria-labelledby="cbom-artifact-assets">
      <h4 id="cbom-artifact-assets">Asset inventory</h4>
      {assets.length ? <PagedTable rows={assets} label="CBOM asset inventory" headers={["Asset", "Type", "BOM reference"]}
        renderRow={(asset) => <tr key={asset["bom-ref"]}>
          <td>{asset.name}</td><td>{asset.cryptoProperties?.assetType ?? asset.type}</td><td><code>{asset["bom-ref"]}</code></td>
        </tr>} /> : <p>This version contains no observed assets.</p>}
    </section>
    <section aria-labelledby="cbom-artifact-relationships">
      <h4 id="cbom-artifact-relationships">Relationships</h4>
      {relationships.length ? <PagedTable rows={relationships} label="CBOM relationships" headers={["Source reference", "Relationship", "Target reference"]}
        renderRow={({ ref, relation, target }) => <tr key={`${ref}/${relation}/${target}`}>
          <td><code>{ref}</code></td><td>{relation}</td><td><code>{target}</code></td>
        </tr>} /> : <p>No relationships were recorded in this version.</p>}
    </section>
  </section>;
}
