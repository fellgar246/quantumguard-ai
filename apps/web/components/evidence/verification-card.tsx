"use client";

import { useEffect, useRef, useState } from "react";
import {
  MAX_MANIFEST_BYTES,
  modePresentation,
  type SignedArtifactDetail,
  type SignedArtifactVerification,
  verificationPresentation,
} from "../../src/evidence";
import { utcLabel } from "../../src/scans";
import { sessionChangeChannel, WorkspaceError, workspaceRequest } from "../../src/workspace";
import { Badge, Button, Card } from "../ui/primitives";
import { handleWorkspaceError, useWorkspace } from "../workspace/session";

export function SignatureVerificationCard({ artifact }: { artifact: SignedArtifactDetail }) {
  const session = useWorkspace();
  const [verification, setVerification] = useState<SignedArtifactVerification>();
  const [requireReal, setRequireReal] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [copiedId, setCopiedId] = useState<string>();
  const pending = useRef<AbortController | null>(null);
  const statusRegion = useRef<HTMLDivElement>(null);
  const errorRegion = useRef<HTMLDivElement>(null);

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
    if (verification) statusRegion.current?.focus();
  }, [verification]);

  useEffect(() => {
    if (error) errorRegion.current?.focus();
  }, [error]);

  async function runVerify() {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError(undefined);
    setVerification(undefined);
    try {
      const result = await workspaceRequest<SignedArtifactVerification>(
        `artifacts/${artifact.id}/verify`,
        {
          method: "POST",
          session,
          signal: controller.signal,
          body: { require_real: requireReal },
        },
      );
      if (controller.signal.aborted) return;
      setVerification(result);
    } catch (cause) {
      if (controller.signal.aborted) return;
      if (cause instanceof WorkspaceError && cause.status === 503) {
        setError(cause.message || "The signature verification provider is temporarily unavailable.");
      } else {
        setError(handleWorkspaceError(cause));
      }
    } finally {
      if (pending.current === controller) pending.current = null;
      setBusy(false);
    }
  }

  async function copyDigest(id: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
    } catch {
      setCopiedId(undefined);
    }
  }

  const mode = modePresentation(artifact.mode, artifact.provider);
  const presentation = verificationPresentation(verification);
  const statusLabel = busy ? "Verification in progress" : error ? "Verification failed" : presentation.label;
  const checksById = new Map(verification?.artifact_checks.map((check) => [check.id, check]));

  return (
    <Card className="registry-card" aria-labelledby="signature-verification-heading">
      <div className="scan-filters">
        <div>
          <h2 id="signature-verification-heading" tabIndex={-1}>Signature verification</h2>
          <p>Server-side check of canonical manifest bytes, artifact SHA-256 digests and trusted key identity.</p>
        </div>
        <div className="copilot-status">
          <Badge className={`tone-${mode.tone}`}>{mode.label}</Badge>
          <Badge className={`tone-${error ? "medium" : presentation.tone}`}>{statusLabel}</Badge>
        </div>
      </div>

      <div
        ref={statusRegion}
        tabIndex={-1}
        aria-live="polite"
        className="callout"
      >
        <p><strong>{statusLabel}</strong></p>
        {!busy && !error && <p>{presentation.summary}</p>}
        {verification ? (
          <p className="muted">
            Checked <time dateTime={verification.checked_at}>{utcLabel(verification.checked_at)}</time>
            {" · "}Reason: <code>{verification.reason}</code>
            {verification.key_status ? <>{" · "}Key status: <code>{verification.key_status}</code></> : null}
          </p>
        ) : null}
      </div>

      {error ? (
        <div ref={errorRegion} role="alert" tabIndex={-1} className="error-summary">
          <p>{error}</p>
        </div>
      ) : null}

      <div className="copilot-status">
        <label className="checkbox-label">
          <input
            type="checkbox"
            checked={requireReal}
            onChange={(event) => setRequireReal(event.target.checked)}
            disabled={busy}
          />
          <span>Require real PQC signature (reject simulated)</span>
        </label>
        <Button
          className="primary-button"
          disabled={busy || !artifact.permissions.verify}
          onClick={() => { void runVerify(); }}
        >
          {busy ? "Verifying..." : "Verify on server"}
        </Button>
      </div>

      <dl className="evidence-details">
        <div>
          <dt>Trusted key identity</dt>
          <dd><code>{artifact.key_id}</code></dd>
        </div>
        <div>
          <dt>Algorithm</dt>
          <dd><code>{artifact.algorithm}</code></dd>
        </div>
        <div>
          <dt>Canonical manifest size</dt>
          <dd>{artifact.manifest_bytes_length} / {MAX_MANIFEST_BYTES} UTF-8 bytes</dd>
        </div>
        <div>
          <dt>Signed at</dt>
          <dd><time dateTime={artifact.signed_at}>{utcLabel(artifact.signed_at)}</time></dd>
        </div>
        <div>
          <dt>Manifest SHA-256</dt>
          <dd>
            <code className="break-all">{artifact.manifest_sha256}</code>{" "}
            <Button
              type="button"
              onClick={() => { void copyDigest("manifest", artifact.manifest_sha256); }}
            >
              {copiedId === "manifest" ? "Copied" : "Copy digest"}
            </Button>
          </dd>
        </div>
      </dl>

      <h3>Covered artifacts ({artifact.artifacts.length})</h3>
      <ul className="inventory-observations">
        {artifact.artifacts.map((item) => {
          const check = checksById.get(item.id);
          const badgeTone = !check ? "unknown" : check.matched ? "success" : "critical";
          const badgeText = !check ? "Pending check" : check.matched ? "Digest matched" : check.reason;
          return (
            <li key={item.id} className="stack-item">
              <div className="copilot-status">
                <strong>{item.id}</strong>
                <Badge className={`tone-${badgeTone}`}>{badgeText}</Badge>
              </div>
              <p className="muted">
                {item.kind} · {item.media_type} · {item.size_bytes} bytes
              </p>
              <p>
                <code className="break-all">{item.sha256}</code>{" "}
                <Button
                  type="button"
                  onClick={() => { void copyDigest(item.id, item.sha256); }}
                >
                  {copiedId === item.id ? "Copied" : "Copy digest"}
                </Button>
              </p>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}
