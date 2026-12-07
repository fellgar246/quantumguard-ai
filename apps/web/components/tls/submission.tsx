"use client";

import { useState } from "react";
import { utcLabel } from "../../src/scans";
import { tlsProfiles, type TLSJob } from "../../src/tls";
import type { Application, Authorization, Endpoint } from "../../src/workspace";
import { Select } from "../ui/primitives";
import { RecordState, RegistryCard, ScopedForm, usePagedRecord } from "../workspace/records";

export function TLSSubmission({ onQueued }: { onQueued: (job: TLSJob) => void }) {
  const [application, setApplication] = useState<Application>();
  const { result, controls } = usePagedRecord<Application>("applications", 0, { label: "TLS application pages" });
  const choices = result?.value?.items;
  return <RegistryCard title="Request a TLS scan">
    <p>Use a registered endpoint and an active authorization with a B12 fixture scope.</p>
    {choices ? <div className="scan-filters">
      <label>Application<Select value={application?.id ?? ""} onChange={(event) =>
        setApplication(choices.find(({ id }) => id === event.target.value))}>
        <option value="">Select an application</option>
        {application && !choices.some(({ id }) => id === application.id) && <option value={application.id}>{application.name}</option>}
        {choices.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
      </Select></label>
    </div> : <RecordState result={result} loading="Loading applications." />}
    {choices && !choices.length && <p role="status">No registered applications on this page.</p>}
    {controls}
    {application && <EndpointPicker key={application.id} application={application.id} onQueued={onQueued} />}
  </RegistryCard>;
}

function EndpointPicker({ application, onQueued }: { application: string; onQueued: (job: TLSJob) => void }) {
  const [endpoint, setEndpoint] = useState<Endpoint>();
  const { result, controls } = usePagedRecord<Endpoint>(`applications/${application}/endpoints`, 0, { label: "TLS endpoint pages" });
  const choices = result?.value?.items;
  return <>
    {choices ? <div className="scan-filters">
      <label>Registered endpoint<Select value={endpoint?.id ?? ""} onChange={(event) =>
        setEndpoint(choices.find(({ id }) => id === event.target.value))}>
        <option value="">Select an endpoint</option>
        {endpoint && !choices.some(({ id }) => id === endpoint.id) &&
          <option value={endpoint.id}>{endpoint.host} · Port {endpoint.port}</option>}
        {choices.map(({ id, host, port }) => <option key={id} value={id}>{host} · Port {port}</option>)}
      </Select></label>
    </div> : <RecordState result={result} loading="Loading registered endpoints." />}
    {choices && !choices.length && <p role="status">No registered endpoints on this page.</p>}
    {controls}
    {endpoint && <AuthorizedRequest key={endpoint.id} application={application} endpoint={endpoint.id} onQueued={onQueued} />}
  </>;
}

function AuthorizedRequest({ application, endpoint, onQueued }: {
  application: string; endpoint: string; onQueued: (job: TLSJob) => void;
}) {
  const { result, controls, cursor } = usePagedRecord<Authorization>(`applications/${application}/authorizations`, 0,
    { label: "TLS authorization pages" });
  const grants = result?.value?.items.filter(({ status, scope }) =>
    status === "active" && scope.kind === "endpoint" && scope.endpoint_id === endpoint);
  return <>
    {!grants ? <RecordState result={result} loading="Loading endpoint authorizations." /> : grants.length ?
      <ScopedForm<TLSJob> key={cursor ?? "first"} path="tls-scans" label="Queue TLS scan" onSave={onQueued} fields={(data) => ({
        application_id: application,
        endpoint_id: endpoint,
        authorization_id: data.get("authorization_id"),
        profile_id: data.get("profile_id"),
      })}>
        <label>Endpoint authorization<Select name="authorization_id" required defaultValue={grants.length === 1 ? grants[0].id : ""}>
          <option value="">Select an active authorization</option>
          {grants.map(({ id, expires_at }) => <option key={id} value={id}>{id.slice(0, 8)} · Expires {utcLabel(expires_at)}</option>)}
        </Select></label>
        <label>TLS profile<Select name="profile_id" required defaultValue="">
          <option value="">Select a profile</option>
          {Object.entries(tlsProfiles).map(([id, label]) => <option key={id} value={id}>{label} · {id}</option>)}
        </Select></label>
      </ScopedForm> : <p role="status">No active authorizations for this endpoint on this page.</p>}
    {controls}
  </>;
}
