"use client";

import Link from "next/link";
import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  evidenceSubjectLabels, signableSubjectKinds, type SignableSubjectKind, type SignedArtifactDetail,
} from "../../src/evidence";
import { scanIdPattern } from "../../src/scans";
import { sessionChangeChannel, workspaceRequest } from "../../src/workspace";
import { Button, Card, Input, Select } from "../ui/primitives";
import { handleWorkspaceError, useWorkspace } from "../workspace/session";

export function EvidenceSignForm({ initialKind, initialId, onSigned }: {
  initialKind: SignableSubjectKind; initialId: string; onSigned: () => void;
}) {
  const session = useWorkspace();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [signed, setSigned] = useState<SignedArtifactDetail>();
  const outcome = useRef<HTMLDivElement>(null);
  const pending = useRef<AbortController | null>(null);

  useEffect(() => {
    const cancel = () => pending.current?.abort();
    const channel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel(sessionChangeChannel) : null;
    channel?.addEventListener("message", cancel);
    window.addEventListener("pagehide", cancel);
    return () => {
      cancel();
      channel?.close();
      window.removeEventListener("pagehide", cancel);
    };
  }, []);
  useEffect(() => {
    if (signed || error) outcome.current?.focus();
  }, [signed, error]);

  async function sign(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current || session.active.role === "viewer") return;
    setError("");
    setSigned(undefined);
    const fields = new FormData(event.currentTarget);
    const id = String(fields.get("object_id") ?? "").trim();
    const kind = fields.get("subject_kind");
    if (!scanIdPattern.test(id) || (kind !== "cbom_export" && kind !== "remediation_reassessment")) {
      setError("Enter a valid CBOM version or reassessment ID.");
      return;
    }
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    try {
      const result = await workspaceRequest<SignedArtifactDetail>(`artifacts/${id}/sign`, {
        method: "POST", session, signal: request.signal, body: { subject_kind: kind },
      });
      if (request.signal.aborted) return;
      setSigned(result);
      onSigned();
    } catch (cause) {
      if (!request.signal.aborted) setError(handleWorkspaceError(cause));
    } finally {
      pending.current = null;
      if (!request.signal.aborted) setBusy(false);
    }
  }

  if (session.active.role === "viewer") return null;
  return <Card id="sign-evidence" className="registry-card" aria-labelledby="sign-evidence-heading">
    <h2 id="sign-evidence-heading">Sign evidence</h2>
    <p>Creates a manifest with the local simulated signer.</p>
    <form className="workspace-form" method="post" onSubmit={(event) => void sign(event)}>
      <label>Source type
        <Select name="subject_kind" defaultValue={initialKind} disabled={busy}>
          {signableSubjectKinds.map((kind) => <option key={kind} value={kind}>{evidenceSubjectLabels[kind]}</option>)}
        </Select>
      </label>
      <label>Source ID
        <Input name="object_id" defaultValue={initialId} required maxLength={36} disabled={busy} />
      </label>
      <Button className="primary-button" type="submit" disabled={busy}>
        {busy ? "Signing…" : "Create simulated signature"}
      </Button>
    </form>
    {error && <div ref={outcome} role="alert" tabIndex={-1} className="registry-error">{error}</div>}
    {signed && <div ref={outcome} tabIndex={-1} className="callout">
      <p role="status">Simulated signature created.</p>
      <Link href={`/evidence/${signed.id}`} prefetch={false}>Inspect signed manifest</Link>
    </div>}
  </Card>;
}
