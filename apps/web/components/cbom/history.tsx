"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { type CBOMVersion, versionFilters, versionPageSize } from "../../src/cbom";
import { scanLabels, utcLabel } from "../../src/scans";
import type { Application, Repository } from "../../src/workspace";
import { PageHeading } from "../layout/page-heading";
import { Select } from "../ui/primitives";
import { RecordState, RegistryCard, usePagedRecord } from "../workspace/records";
import { useWorkspace } from "../workspace/session";

type HistoryProps = { initialApplication: string; initialRepository: string; initialCursor?: string; focusVersion?: string };

export function CBOMHistory(props: HistoryProps) {
  const session = useWorkspace();
  if (session.active.role === "viewer") return <>
    <PageHeading title="CBOM explorer" description={session.active.name} />
    <p role="alert">CBOM access requires an administrator or analyst.</p>
  </>;
  return <HistoryContent key={[props.initialApplication, props.initialRepository, props.initialCursor, props.focusVersion].join("/")}
    {...props} />;
}

function HistoryContent({ initialApplication, initialRepository, initialCursor, focusVersion }: HistoryProps) {
  const session = useWorkspace();
  const [scope, setScope] = useState({ application: initialApplication, repository: initialRepository, cursor: initialCursor, focus: focusVersion });
  const heading = useRef<HTMLHeadingElement>(null);
  const applications = usePagedRecord<Application>("applications", 0, { label: "Application pages" });
  const choices = applications.result?.value?.items ?? [];
  return <div className="scan-stack cbom-stack">
    <PageHeading title="CBOM explorer" description={session.active.name} headingRef={heading} />
    <RegistryCard title="Version history">
      <div className="scan-filters">
        <label>Application<Select value={scope.application} onChange={(event) => {
          setScope({ application: event.target.value, repository: "", cursor: undefined, focus: undefined });
        }}>
          <option value="">Select an application</option>
          {scope.application && !choices.some(({ id }) => id === scope.application) &&
            <option value={scope.application}>Selected application</option>}
          {choices.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
        </Select></label>
        {scope.application && <RepositoryFilter key={scope.application} application={scope.application} value={scope.repository}
          onChange={(repository) => setScope({ application: scope.application, repository, cursor: undefined, focus: undefined })} />}
      </div>
      {!applications.result?.value ? <RecordState result={applications.result} loading="Loading applications." /> : applications.controls}
      {scope.application && <VersionList key={`${scope.application}/${scope.repository}`} application={scope.application}
        repository={scope.repository} initialCursor={scope.cursor} focusVersion={scope.focus}
        onMissingFocus={() => heading.current?.focus()} />}
    </RegistryCard>
  </div>;
}

function RepositoryFilter({ application, value, onChange }: { application: string; value: string; onChange: (id: string) => void }) {
  const repositories = usePagedRecord<Repository>(`applications/${application}/repositories`, 0, { label: "Repository pages" });
  const choices = repositories.result?.value?.items ?? [];
  return <>
    <label>Repository<Select value={value} onChange={(event) => onChange(event.target.value)}>
      <option value="">All repositories</option>
      {value && !choices.some(({ id }) => id === value) && <option value={value}>Selected repository</option>}
      {choices.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
    </Select></label>
    {repositories.controls}
  </>;
}

function VersionList({ application, repository, initialCursor, focusVersion, onMissingFocus }: {
  application: string; repository: string; initialCursor?: string; focusVersion?: string; onMissingFocus: () => void;
}) {
  const filters = versionFilters(application, repository);
  const path = `cboms?${filters}&limit=${versionPageSize}`;
  const history = usePagedRecord<CBOMVersion>(path, 0, { initialCursor, label: "CBOM history pages" });
  const rows = history.result?.value?.items;
  const restored = useRef(false);
  useEffect(() => {
    if (focusVersion && !restored.current && (history.result?.error || (rows && !rows.some(({ id }) => id === focusVersion)))) {
      onMissingFocus();
      restored.current = true;
    }
  }, [focusVersion, history.result?.error, onMissingFocus, rows]);
  if (history.cursor) filters.set("cursor", history.cursor);
  return <>
    {!rows ? <RecordState result={history.result} loading="Loading CBOM versions." /> : rows.length ?
      <ul className="registry-list" aria-label="CBOM versions">
        {rows.map((version) => <li key={version.id}>
          <div>
            <Link href={`/cbom/${version.id}?${filters}`} prefetch={false} ref={(node) => {
              if (node && version.id === focusVersion && !restored.current) {
                node.focus();
                restored.current = true;
              }
            }}>View version {version.id.slice(0, 8)}</Link>
            <code>{version.provenance.snapshot}</code>
          </div>
          <div>
            <span>{scanLabels[version.coverage.status]} · {version.asset_count} assets · CycloneDX {version.provenance.profile.spec_version}</span>
            <time dateTime={version.published_at}>{utcLabel(version.published_at)}</time>
          </div>
        </li>)}
      </ul> : <p role="status">No live CBOM versions match this selection.</p>}
    {history.controls}
  </>;
}
