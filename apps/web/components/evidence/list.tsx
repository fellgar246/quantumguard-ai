"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import {
  evidenceSubjectLabels,
  type EvidenceSubjectKind,
  modePresentation,
  type SignableSubjectKind,
  type SignedArtifactPage,
  subjectKinds,
} from "../../src/evidence";
import { utcLabel } from "../../src/scans";
import { PageHeading } from "../layout/page-heading";
import { Badge, Button, Card } from "../ui/primitives";
import { RecordState, useRecord } from "../workspace/records";
import { EvidenceSignForm } from "./sign-form";

export function EvidenceList({ initialKind, initialCursor, focusId, signKind, signId }: {
  initialKind: EvidenceSubjectKind | ""; initialCursor: string; focusId: string;
  signKind: SignableSubjectKind; signId: string;
}) {
  const [kind, setKind] = useState<EvidenceSubjectKind | "">(initialKind);
  const [cursor, setCursor] = useState(initialCursor);
  const [history, setHistory] = useState<string[]>([]);
  const [refreshTick, setRefreshTick] = useState(0);

  const params = new URLSearchParams({ limit: "25" });
  if (kind) params.set("subject_kind", kind);
  if (cursor) params.set("cursor", cursor);
  const result = useRecord<SignedArtifactPage>(`artifacts?${params.toString()}`, refreshTick);
  const page = result?.value;
  const returnLink = useRef<HTMLAnchorElement>(null);
  const restored = useRef(false);
  useEffect(() => {
    if (page && returnLink.current && !restored.current) {
      returnLink.current.focus();
      restored.current = true;
    }
  }, [page]);

  return (
    <div className="scan-stack signed-evidence">
      <PageHeading
        title="Signed evidence"
        description="Inspect canonical evidence manifests, key identity, provider mode and server-side signature verification."
        actions={
          <Button onClick={() => setRefreshTick((value) => value + 1)}>
            Refresh
          </Button>
        }
      />

      <EvidenceSignForm initialKind={signKind} initialId={signId} onSigned={() => {
        setCursor("");
        setHistory([]);
        setRefreshTick((value) => value + 1);
      }} />

      <Card className="registry-card">
        <div className="scan-filters">
          <label htmlFor="evidence-subject-filter">Evidence type</label>
          <select
            id="evidence-subject-filter"
            value={kind}
            onChange={(event) => {
              setKind(event.target.value as EvidenceSubjectKind | "");
              setCursor("");
              setHistory([]);
            }}
          >
            <option value="">All evidence types</option>
            {subjectKinds.map((value) => (
              <option key={value} value={value}>{evidenceSubjectLabels[value]}</option>
            ))}
          </select>
        </div>

        {!page ? (
          <RecordState result={result} loading="Loading signed evidence." />
        ) : page.items.length === 0 ? (
          <p className="empty-state">
            No signed evidence manifests match the current filter in this workspace.
          </p>
        ) : (
          <>
            <div className="table-scroll" role="region" aria-label="Signed evidence table" tabIndex={0}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Evidence</th>
                    <th scope="col">Provider mode</th>
                    <th scope="col">Key identity</th>
                    <th scope="col">Canonical bytes</th>
                    <th scope="col">Signed at</th>
                    <th scope="col">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {page.items.map((item) => {
                    const mode = modePresentation(item.mode, item.provider);
                    const from = new URLSearchParams();
                    if (kind) from.set("from", kind);
                    if (cursor) from.set("cursor", cursor);
                    const href = `/evidence/${item.id}${from.size ? `?${from}` : ""}`;
                    return (
                      <tr key={item.id}>
                        <td>
                          <strong>{evidenceSubjectLabels[item.subject_kind]}</strong>
                          <div className="muted"><code>{item.id}</code></div>
                        </td>
                        <td>
                          <Badge className={`tone-${mode.tone}`}>{mode.label}</Badge>
                        </td>
                        <td><code>{item.key_id}</code></td>
                        <td>{item.manifest_bytes_length} B</td>
                        <td><time dateTime={item.signed_at}>{utcLabel(item.signed_at)}</time></td>
                        <td>
                          <Link className="text-link" href={href} prefetch={false}
                            ref={item.id === focusId ? returnLink : undefined}>
                            Inspect &amp; verify
                          </Link>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <nav className="pagination" aria-label="Signed evidence pagination">
              <span>{page.items.length} manifest{page.items.length === 1 ? "" : "s"} shown</span>
              <div>
                <Button
                  disabled={!cursor}
                  onClick={() => {
                    const previous = history[history.length - 1] ?? "";
                    setHistory((items) => items.slice(0, -1));
                    setCursor(previous);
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
    </div>
  );
}
