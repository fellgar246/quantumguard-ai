"use client";

import Link from "next/link";
import { useState } from "react";
import { useWorkspace } from "./session";
import { ApplicationForm, RecordState, RegistryCard, usePagedRecord } from "./records";
import { PageHeading } from "../layout/page-heading";
import { AsyncBoundary } from "../shared/async-boundary";
import type { Application } from "../../src/workspace";

export function ApplicationRegistry() {
  const session = useWorkspace();
  const [revision, setRevision] = useState(0);
  const { result, controls, reset } = usePagedRecord<Application>("applications", revision);
  return <>
    <PageHeading title="Applications" description={`Registered assets in ${session.active.name}.`} />
    <RegistryCard title="Application registry">
      {!result?.value ? <RecordState result={result} loading="Loading applications." /> : result.value.items.length ? <>
        <div className="table-scroll" role="region" aria-label="Registered applications" tabIndex={0}>
          <table className="data-table">
            <caption className="sr-only">Registered applications in the active organization</caption>
            <thead><tr><th scope="col">Application</th><th scope="col">Owner</th><th scope="col">Environment</th><th scope="col">Criticality</th></tr></thead>
            <tbody>{result.value.items.map((app) => <tr key={app.id}>
              <td><Link href={`/applications/${app.id}`} prefetch={false}>{app.name}</Link></td>
              <td>{app.owner}</td><td>{app.environment}</td><td>{app.criticality}</td>
            </tr>)}</tbody>
          </table>
        </div>
        {controls}
      </> : <AsyncBoundary status="empty" message="There are no applications in this workspace." />}
    </RegistryCard>
    {session.active.role === "admin" && <RegistryCard title="Register an application">
      <ApplicationForm onSave={() => { reset(); setRevision((value) => value + 1); }} />
    </RegistryCard>}
  </>;
}
