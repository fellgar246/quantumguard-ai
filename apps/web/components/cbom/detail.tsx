"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { type CBOMDocument, cbomFilename, type CBOMVersion, versionFilters } from "../../src/cbom";
import { signingPath } from "../../src/evidence";
import { scanLabels, utcLabel } from "../../src/scans";
import { sessionChangeChannel, workspaceResponse } from "../../src/workspace";
import { PageHeading } from "../layout/page-heading";
import { Button } from "../ui/primitives";
import { RecordState, RegistryCard, useRecord } from "../workspace/records";
import { handleWorkspaceError, useWorkspace } from "../workspace/session";
import { CBOMCompare } from "./comparison";
import { CBOMContents } from "./contents";

export function CBOMDetail({ id, historyQuery }: { id: string; historyQuery: string }) {
  const session = useWorkspace();
  if (session.active.role === "viewer") return <>
    <PageHeading title="CBOM version" description={session.active.name} />
    <p role="alert">CBOM access requires an administrator or analyst.</p>
  </>;
  return <DetailContent id={id} historyQuery={historyQuery} />;
}

function DetailContent({ id, historyQuery }: { id: string; historyQuery: string }) {
  const session = useWorkspace();
  const heading = useRef<HTMLHeadingElement>(null);
  const result = useRecord<CBOMVersion>(`cboms/${id}`, 0);
  useEffect(() => { heading.current?.focus(); }, []);
  const version = result?.value;
  const history = new URLSearchParams(historyQuery);
  const back = version && history.get("application_id") !== version.application_id
    ? versionFilters(version.application_id, "") : history;
  if (version) back.set("focus_version", id);

  return <div className="scan-stack cbom-stack">
    <Link href={back.size ? `/cbom?${back}` : "/cbom"} prefetch={false}>Back to CBOM history</Link>
    <PageHeading title="CBOM version" description={session.active.name} headingRef={heading} />
    {!version ? <RecordState result={result} loading="Loading CBOM version." /> : <>
      <nav className="section-links" aria-label="CBOM sections">
        <a href="#cbom-summary">Summary</a><a href="#cbom-contents">Contents</a><a href="#cbom-compare">Compare</a>
      </nav>
      <div id="cbom-summary" tabIndex={-1}><RegistryCard title="Version summary">
        <dl className="evidence-details">
          <div><dt>Version ID</dt><dd><code>{version.id}</code></dd></div>
          <div><dt>Authorized snapshot</dt><dd><code>{version.provenance.snapshot}</code></dd></div>
          <div><dt>Format</dt><dd>CycloneDX {version.provenance.profile.spec_version}</dd></div>
          <div><dt>Coverage</dt><dd>{scanLabels[version.coverage.status]} · {version.coverage.coverage.files_analyzed} of {version.coverage.coverage.files_eligible} files analyzed</dd></div>
          <div><dt>Observed assets</dt><dd>{version.asset_count}</dd></div>
          <div><dt>Published</dt><dd><time dateTime={version.published_at}>{utcLabel(version.published_at)}</time></dd></div>
          <div><dt>Expires</dt><dd><time dateTime={version.expires_at}>{utcLabel(version.expires_at)}</time></dd></div>
          <div><dt>Artifact checksum</dt><dd><code>{version.artifact_sha256}</code></dd></div>
          <div><dt>Source scan</dt><dd><Link href={`/scans/${version.provenance.scan_id}`} prefetch={false}>View source scan</Link></dd></div>
        </dl>
        <Link href={signingPath("cbom_export", version.id)} prefetch={false}>Sign this CBOM</Link>
      </RegistryCard></div>
      <div id="cbom-contents" tabIndex={-1}><VersionArtifact id={id} expiresAt={version.expires_at} /></div>
      <div id="cbom-compare" tabIndex={-1}><CBOMCompare target={version} /></div>
    </>}
  </div>;
}

function VersionArtifact({ id, expiresAt }: { id: string; expiresAt: string }) {
  const session = useWorkspace();
  const [busy, setBusy] = useState<"inspect" | "download">();
  const [error, setError] = useState("");
  const [artifact, setArtifact] = useState<CBOMDocument>();
  const pending = useRef<AbortController | null>(null);
  const contents = useRef<HTMLHeadingElement>(null);
  const inspectButton = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const cancel = () => pending.current?.abort();
    const channel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel(sessionChangeChannel) : null;
    window.addEventListener("pagehide", cancel);
    channel?.addEventListener("message", cancel);
    return () => { cancel(); channel?.close(); window.removeEventListener("pagehide", cancel); };
  }, []);
  useEffect(() => {
    if (!artifact) return;
    contents.current?.focus();
    let timer: ReturnType<typeof setTimeout>;
    function checkExpiry() {
      const remaining = Date.parse(expiresAt) - Date.now();
      if (remaining <= 0) setArtifact(undefined);
      else timer = setTimeout(checkExpiry, Math.min(remaining, 2_147_000_000));
    }
    checkExpiry();
    return () => clearTimeout(timer);
  }, [artifact, expiresAt]);

  async function readArtifact(action: "inspect" | "download") {
    if (pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setBusy(action);
    setError("");
    try {
      const response = await workspaceResponse(`cboms/${id}/download`, { session, signal: request.signal });
      if (action === "inspect") {
        const value = await response.json() as CBOMDocument;
        if (!request.signal.aborted) setArtifact(value);
      } else {
        const blob = await response.blob();
        if (request.signal.aborted) return;
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = cbomFilename(id);
        link.click();
        window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
      }
    } catch (cause) {
      if (!request.signal.aborted) { setArtifact(undefined); setError(handleWorkspaceError(cause)); }
    } finally {
      pending.current = null;
      if (!request.signal.aborted) setBusy(undefined);
    }
  }

  return <RegistryCard title="CBOM artifact">
    <div className="scan-filters">
      <Button ref={inspectButton} disabled={Boolean(busy)} onClick={() => {
        if (artifact) { setArtifact(undefined); inspectButton.current?.focus(); }
        else void readArtifact("inspect");
      }}>{busy === "inspect" ? "Loading contents…" : artifact ? "Hide contents" : "View CBOM contents"}</Button>
      <Button className="primary-button" disabled={Boolean(busy)} onClick={() => { void readArtifact("download"); }}>
        {busy === "download" ? "Preparing download…" : "Download CBOM"}
      </Button>
    </div>
    {error && <p className="registry-error" role="alert">{error}</p>}
    {artifact && <CBOMContents document={artifact} headingRef={contents} />}
  </RegistryCard>;
}
