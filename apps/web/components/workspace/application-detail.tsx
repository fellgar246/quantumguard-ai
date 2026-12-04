"use client";

import Link from "next/link";
import { useState } from "react";
import { type Application, type Authorization, type Endpoint, type GrantScope, type Repository, workspaceRequest } from "../../src/workspace";
import { PageHeading } from "../layout/page-heading";
import { AsyncBoundary } from "../shared/async-boundary";
import { Badge, Button, Input, Select } from "../ui/primitives";
import { ApplicationForm, RecordState, RegistryCard, ScopedForm, usePagedRecord, useRecord } from "./records";
import { handleWorkspaceError, useWorkspace } from "./session";

export function ApplicationDetails({ id }: { id: string }) {
  const session = useWorkspace();
  const admin = session.active.role === "admin";
  const [revision, setRevision] = useState(0);
  const [sourcesRevision, setSourcesRevision] = useState(0);
  const path = `applications/${id}`;
  const record = useRecord<Application>(path, revision);
  const refresh = () => setRevision((count) => count + 1);
  if (!record?.value) return <>
    <Link href="/applications" prefetch={false}>Back to applications</Link>
    <RecordState result={record} loading="Loading application." />
  </>;
  const app = record.value;
  return <>
    <Link href="/applications" prefetch={false}>Back to applications</Link>
    <PageHeading title={app.name} description={`${app.environment} · ${session.active.name}`}
      actions={<Button disabled>Run scan<span className="sr-only"> unavailable in the asset registry</span></Button>} />
    <nav className="section-links" aria-label="Application sections">
      <a href="#overview">Overview</a><a href="#repositories">Repositories</a><a href="#endpoints">Endpoints</a><a href="#authorizations">Authorizations</a>
    </nav>
    <div id="overview">
      <RegistryCard title="Overview">
        <dl className="evidence-details">
          <div><dt>Owner</dt><dd>{app.owner}</dd></div><div><dt>Environment</dt><dd>{app.environment}</dd></div>
          <div><dt>Criticality</dt><dd>{app.criticality}</dd></div><div><dt>Sensitivity</dt><dd>{app.sensitivity}</dd></div>
          <div><dt>Confidentiality end date</dt><dd>{app.confidentiality_until}</dd></div>
        </dl>
        <p className="muted-text">Scan execution becomes available in the scan workflow.</p>
        {admin && <details className="registry-disclosure"><summary>Edit application</summary><ApplicationForm record={app} onSave={refresh} /></details>}
      </RegistryCard>
    </div>
    <SourcePanel<Repository> path={`${path}/repositories`} name="Repositories" admin={admin} show={(repo) => repo.name}
      onSave={() => setSourcesRevision((value) => value + 1)}>
      <label>Repository name<Input name="name" maxLength={120} required /></label>
    </SourcePanel>
    <SourcePanel<Endpoint> path={`${path}/endpoints`} name="Endpoints" admin={admin} show={(endpoint) => `${endpoint.host} · Port ${endpoint.port}`}
      onSave={() => setSourcesRevision((value) => value + 1)}>
      <label>Hostname or IP address<Input name="host" maxLength={253} required /></label>
      <label>Port<Input name="port" type="number" min={1} max={65535} defaultValue={443} required /></label>
    </SourcePanel>
    <AuthorizationPanel id={id} admin={admin} sourcesRevision={sourcesRevision} />
  </>;
}

function SourcePanel<T extends Repository | Endpoint>({ path, name, admin, show, children, onSave }: {
  path: string; name: "Repositories" | "Endpoints"; admin: boolean; show: (source: T) => string;
  children: React.ReactNode; onSave: () => void;
}) {
  const [revision, setRevision] = useState(0);
  const { result, controls, reset } = usePagedRecord<T>(path, revision);
  const heading = name === "Repositories" ? "Register repository" : "Register endpoint";
  return <div id={name.toLowerCase()}><RegistryCard title={name}>
    {!result?.value ? <RecordState result={result} loading={`Loading ${name.toLowerCase()}.`} /> : result.value.items.length ? <>
      <ul className="registry-list">{result.value.items.map((source) => <li key={source.id}><span>{show(source)}</span><code>{source.id}</code></li>)}</ul>
      {controls}
    </> : <AsyncBoundary status="empty" message={`No ${name.toLowerCase()} registered.`} />}
    {admin && <details className="registry-disclosure"><summary>{heading}</summary>
      <ScopedForm path={path} fields={(data) => name === "Endpoints" ? { host: data.get("host"), port: Number(data.get("port")) } : Object.fromEntries(data)}
        label={heading} onSave={() => { reset(); setRevision((value) => value + 1); onSave(); }}>
        {children}
      </ScopedForm>
    </details>}
  </RegistryCard></div>;
}

function formatExpiry(value: string) {
  return new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" }).format(new Date(value));
}

function AuthorizationPanel({ id, admin, sourcesRevision }: { id: string; admin: boolean; sourcesRevision: number }) {
  const session = useWorkspace();
  const [revision, setRevision] = useState(0);
  const [kind, setKind] = useState<GrantScope["kind"]>("repository");
  const [revoking, setRevoking] = useState<string | null>(null);
  const [error, setError] = useState("");
  const { result, controls, reset } = usePagedRecord<Authorization>(`applications/${id}/authorizations`, revision);
  const refresh = () => setRevision((value) => value + 1);
  async function revoke(grant: Authorization) {
    if (revoking) return;
    setRevoking(grant.id);
    setError("");
    try {
      await workspaceRequest(`authorizations/${grant.id}/revoke`, { session, method: "POST" });
      refresh();
    } catch (error) {
      setError(handleWorkspaceError(error));
    } finally {
      setRevoking(null);
    }
  }
  return <div id="authorizations"><RegistryCard title="Authorizations">
    {error && <AsyncBoundary status="failed" message={error} />}
    {!result?.value ? <RecordState result={result} loading="Loading authorizations." /> : result.value.items.length ? <>
      <ul className="registry-list">{result.value.items.map((grant) => <li key={grant.id}>
        <div><strong>{grant.scope.kind === "endpoint" ? "Endpoint" : "Repository snapshot"}</strong>
          <code>{grant.scope.kind === "endpoint" ? grant.scope.endpoint_id : `${grant.scope.repository_id} · ${grant.scope.snapshot}`}</code>
          <span>Expires {formatExpiry(grant.expires_at)} UTC</span></div>
        <Badge>{grant.status}</Badge>
        {admin && grant.status === "active" && <Button disabled={revoking !== null} onClick={() => { void revoke(grant); }}>Revoke authorization</Button>}
      </li>)}</ul>
      {controls}
    </> : <AsyncBoundary status="empty" message="There is no authorized scope for this application." />}
    {admin && <details className="registry-disclosure"><summary>Grant authorization</summary>
      <ScopedForm path="authorizations" label="Grant authorization" onSave={() => { reset(); refresh(); }} fields={(data) => ({
        application_id: id, expires_at: new Date(String(data.get("expires_at"))).toISOString(),
        scope: kind === "repository" ? { kind, repository_id: data.get("target"), snapshot: data.get("snapshot") } : { kind, endpoint_id: data.get("target") },
      })}>
        <label>Target type<Select value={kind} onChange={(event) => setKind(event.target.value === "endpoint" ? "endpoint" : "repository")}>
          <option value="repository">Repository snapshot</option><option value="endpoint">Endpoint</option>
        </Select></label>
        <SourcePicker key={kind} id={id} kind={kind} revision={sourcesRevision} />
        {kind === "repository" && <label>Exact snapshot<Input name="snapshot" placeholder="commit: or sha256: followed by the full digest" required /></label>}
        <label>Expiry (local time)<Input name="expires_at" type="datetime-local" required /></label>
      </ScopedForm>
    </details>}
  </RegistryCard></div>;
}

function SourcePicker({ id, kind, revision }: { id: string; kind: GrantScope["kind"]; revision: number }) {
  const noun = kind === "repository" ? "repository" : "endpoint";
  const { result, controls } = usePagedRecord<Repository | Endpoint>(
    `applications/${id}/${kind === "repository" ? "repositories" : "endpoints"}`, revision,
  );
  return <>
    <label>{`Registered ${noun}`}<Select name="target" required defaultValue="">
      <option value="" disabled>{`Select a ${noun}`}</option>
      {result?.value?.items.map((source) => <option value={source.id} key={source.id}>
        {"name" in source ? source.name : `${source.host}:${source.port}`}
      </option>)}
    </Select></label>
    {controls}
    {result?.error && <AsyncBoundary status="failed" message={result.error} />}
  </>;
}
