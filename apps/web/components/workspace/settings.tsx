"use client";

import { useState } from "react";
import type { Member } from "../../src/workspace";
import { PageHeading } from "../layout/page-heading";
import { AsyncBoundary } from "../shared/async-boundary";
import { Button, Input, Select } from "../ui/primitives";
import { RecordState, RegistryCard, ScopedForm, useRecord } from "./records";
import { useWorkspace } from "./session";

function RoleSelect({ role }: { role?: Member["role"] }) {
  return <Select name="role" defaultValue={role ?? "viewer"}>
    <option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Administrator</option>
  </Select>;
}

function MemberDirectory() {
  const session = useWorkspace();
  const [revision, setRevision] = useState(0);
  const [pages, setPages] = useState<string[]>([]);
  const after = pages.at(-1);
  const result = useRecord<Member[]>(after ? `memberships?after=${encodeURIComponent(after)}` : "memberships", revision);
  const reload = () => setRevision((value) => value + 1);
  const pageEnd = result?.value?.at(-1)?.user_id;
  return <>
    <RegistryCard title="Organization membership">
      {!result?.value ? <RecordState result={result} loading="Loading memberships." /> : result.value.length ?
        <ul className="registry-list">{result.value.map((member) => <li key={member.user_id}>
          <div><code>{member.user_id}</code><span>{member.role} · {member.active ? "Active" : "Inactive"}</span></div>
          <details className="registry-disclosure"><summary>Edit membership</summary>
            <ScopedForm path={`memberships/${member.user_id}`} method="PATCH" label="Save membership" onSave={reload}
              fields={(data) => ({ role: data.get("role"), active: data.has("active") })}>
              <label>Role<RoleSelect key={member.role} role={member.role} /></label>
              <label className="inline-field"><input name="active" type="checkbox" defaultChecked={member.active} key={String(member.active)} /> Active membership</label>
            </ScopedForm>
          </details>
        </li>)}</ul> : <AsyncBoundary status="empty" message="No memberships on this page." />}
      {(pages.length > 0 || result?.value?.length === 100) && <nav className="pagination" aria-label="Membership pages">
        <Button disabled={!pages.length} onClick={() => setPages((items) => items.slice(0, -1))}>Previous</Button>
        <Button disabled={result?.value?.length !== 100} onClick={() => { if (pageEnd) setPages((items) => [...items, pageEnd]); }}>Next</Button>
      </nav>}
    </RegistryCard>
    <RegistryCard title="Add an existing local user">
      <ScopedForm path="memberships" label="Add member" fields={Object.fromEntries} onSave={reload}>
        <label>User email<Input name="email" type="email" required maxLength={254} /></label>
        <label>Role<RoleSelect /></label>
      </ScopedForm>
    </RegistryCard>
    <p className="muted-text">Your identity in this workspace is <code>{session.user_id}</code>.</p>
  </>;
}

export function WorkspaceSettings() {
  const session = useWorkspace();
  return <><PageHeading title="Settings" description={`Access and memberships in ${session.active.name}.`} />
    {session.active.role === "admin" ? <MemberDirectory /> :
      <AsyncBoundary status="denied" message="Membership management is available to organization administrators." />}
  </>;
}
