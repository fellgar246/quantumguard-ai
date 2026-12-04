"use client";

import { flexRender, getCoreRowModel, useReactTable, type ColumnDef } from "@tanstack/react-table";
import { Filter, Search } from "lucide-react";
import { useMemo, useRef, useState, useSyncExternalStore } from "react";
import { fixtureEvidence, severities, type EvidenceRow, type Severity } from "../../src/fixtures";
import { pageWindow, validLimit } from "../../src/pagination";
import { AsyncBoundary } from "../shared/async-boundary";
import { StatusBadge } from "../shared/status-badge";
import { CursorPagination } from "../ui/cursor-pagination";
import { DialogPanel, DialogRoot } from "../ui/dialog";
import { Badge, Card, Input, Select } from "../ui/primitives";

function SeverityBadge({ severity }: { severity: Severity }) {
  return <Badge className={`severity tone-${severity}`}>{severity}</Badge>;
}

const columns: ColumnDef<EvidenceRow>[] = [
  { header: "Evidence", accessorKey: "title" },
  { header: "Application", accessorKey: "application", cell: ({ row }) => <code>{row.original.application}</code> },
  { header: "Severity", accessorKey: "severity", cell: ({ row }) => <SeverityBadge severity={row.original.severity} /> },
  { header: "Source", accessorKey: "evidence" },
  { header: "State", accessorKey: "state", cell: ({ row }) => <StatusBadge status={row.original.state} /> },
];

const evidenceLocationChange = "qg-evidence-location-change";

function subscribeToLocation(callback: () => void) {
  window.addEventListener("popstate", callback);
  window.addEventListener(evidenceLocationChange, callback);
  return () => {
    window.removeEventListener("popstate", callback);
    window.removeEventListener(evidenceLocationChange, callback);
  };
}

export function EvidenceTable() {
  const location = useSyncExternalStore(subscribeToLocation, () => window.location.search, () => "");
  const params = new URLSearchParams(location);
  const [search, setSearch] = useState("");
  const headingRef = useRef<HTMLHeadingElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const limit = validLimit(params.get("limit"));
  const rawSeverity = params.get("severity");
  const severity = severities.find((item) => item === rawSeverity) ?? "";
  const needle = search.trim().toLowerCase();
  const matching = useMemo(() => fixtureEvidence.filter((row) =>
    (!severity || row.severity === severity) && `${row.title} ${row.application} ${row.location}`.toLowerCase().includes(needle),
  ), [severity, needle]);
  const page = pageWindow(matching.length, limit, params.get("cursor"));
  const rows = useMemo(() => matching.slice(page.start, page.end), [matching, page.start, page.end]);
  const selected = fixtureEvidence.find((item) => item.id === params.get("evidence"));

  function update(values: Record<string, string | null>, replace = false) {
    const next = new URLSearchParams();
    const current = {
      severity,
      limit: limit === 25 ? null : String(limit),
      cursor: page.start === 0 ? null : `sample-${page.start}`,
      evidence: selected?.id ?? null,
    };
    for (const [key, value] of Object.entries({ ...current, ...values })) {
      if (value) next.set(key, value);
    }
    const url = next.size ? `/overview?${next.toString()}` : "/overview";
    if (replace) window.history.replaceState(null, "", url);
    else window.history.pushState(null, "", url);
    window.dispatchEvent(new Event(evidenceLocationChange));
  }

  // The v8 table adapter is intentionally evaluated outside React Compiler memoization.
  // eslint-disable-next-line react-hooks/incompatible-library
  const table = useReactTable({
    columns,
    data: rows,
    getCoreRowModel: getCoreRowModel(),
    getRowId: (row) => row.id,
    manualPagination: true,
  });

  return (
    <Card className="evidence-card" id="evidence" aria-labelledby="evidence-heading">
      <div className="panel-heading evidence-heading">
        <div>
          <h2 id="evidence-heading" tabIndex={-1} ref={headingRef}>Evidence inventory</h2>
          <p>Inspect synthetic findings and their source references.</p>
        </div>
        <Badge className="tone-simulation">Demo data</Badge>
      </div>
      <div className="filters">
        <label className="search-field">
          <Search size={16} aria-hidden="true" />
          <span className="sr-only">Search evidence</span>
          <Input placeholder="Search evidence" value={search} onChange={(event) => {
            setSearch(event.target.value);
            if (params.has("cursor")) update({ cursor: null }, true);
          }} />
        </label>
        <label className="select-field">
          <Filter size={15} aria-hidden="true" />
          <span className="sr-only">Filter by severity</span>
          <Select value={severity} onChange={(event) => update({ severity: event.target.value, cursor: null, evidence: null })}>
            <option value="">All severities</option>
            {severities.map((value) => <option key={value} value={value}>{value[0].toUpperCase() + value.slice(1)}</option>)}
          </Select>
        </label>
        <label className="select-field page-size">
          <span>Rows</span>
          <Select aria-label="Rows per page" value={limit} onChange={(event) => update({ limit: event.target.value, cursor: null })}>
            <option value={25}>25</option><option value={50}>50</option><option value={100}>100</option>
          </Select>
        </label>
      </div>
      {matching.length ? (
        <div className="table-scroll" role="region" aria-label="Evidence table" tabIndex={0}>
          <table className="data-table">
            <caption className="sr-only">Synthetic cryptographic evidence</caption>
            <thead>{table.getHeaderGroups().map((group) => (
              <tr key={group.id}>{group.headers.map((header) => (
                <th key={header.id} scope="col">{flexRender(header.column.columnDef.header, header.getContext())}</th>
              ))}</tr>
            ))}</thead>
            <tbody>{table.getRowModel().rows.map((row) => (
              <tr key={row.id}>{row.getVisibleCells().map((cell) => (
                <td key={cell.id}>
                  {cell.column.id === "title" ? (
                    <button className="evidence-link" type="button" onClick={(event) => {
                      triggerRef.current = event.currentTarget;
                      update({ evidence: row.original.id });
                    }}>
                      {row.original.title}
                    </button>
                  ) : flexRender(cell.column.columnDef.cell, cell.getContext())}
                </td>
              ))}</tr>
            ))}</tbody>
          </table>
        </div>
      ) : <AsyncBoundary status="empty" message="No fixture evidence matches the current filters." />}
      <CursorPagination {...page} total={matching.length} onCursorChange={(cursor) => update({ cursor })} />
      <DialogRoot open={Boolean(selected)} onOpenChange={(open) => { if (!open) update({ evidence: null }, true); }}>
        {selected ? (
          <DialogPanel heading={selected.title} description="Synthetic evidence from the demo workspace."
            onCloseAutoFocus={(event) => {
              event.preventDefault();
              (triggerRef.current?.isConnected ? triggerRef.current : headingRef.current)?.focus();
            }}>
            <dl className="evidence-details">
              <div><dt>Application</dt><dd><code>{selected.application}</code></dd></div>
              <div><dt>Severity</dt><dd><SeverityBadge severity={selected.severity} /></dd></div>
              <div><dt>Source type</dt><dd>{selected.evidence}</dd></div>
              <div><dt>Source reference</dt><dd><code>{selected.location}</code></dd></div>
              <div><dt>State</dt><dd><StatusBadge status={selected.state} /></dd></div>
            </dl>
            <p className="muted-text">Remediation is unavailable in this fixture.</p>
          </DialogPanel>
        ) : null}
      </DialogRoot>
    </Card>
  );
}
