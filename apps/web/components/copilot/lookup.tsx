"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { planPath, type PlanReference } from "../../src/migration-plans";
import { scanIdPattern } from "../../src/scans";
import { PageHeading } from "../layout/page-heading";
import { Badge, Button, Input } from "../ui/primitives";
import { RegistryCard, ScopedForm } from "../workspace/records";
import { useWorkspace } from "../workspace/session";

export function PlanLookup() {
  const session = useWorkspace();
  const router = useRouter();
  const [error, setError] = useState("");

  function openPlan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const id = String(new FormData(event.currentTarget).get("plan") ?? "").trim().toLowerCase();
    if (!scanIdPattern.test(id)) {
      setError("Enter a valid migration plan ID.");
      return;
    }
    router.push(planPath(id));
  }

  return <div className="scan-stack copilot-stack">
    <PageHeading title="Migration Copilot" description={session.active.name} />
    {session.active.role === "viewer" ? <p role="alert">Migration plan access requires an administrator or analyst.</p> :
      <>
      <RegistryCard title="Generate from a completed review">
        <div className="copilot-status"><Badge className="tone-simulation">Mock provider</Badge></div>
        <ScopedForm<PlanReference> label="Generate plan" path="migration-plans"
          fields={(data) => ({ source_run_id: String(data.get("source_run_id") ?? "").trim().toLowerCase() })}
          onSave={(plan) => router.push(planPath(plan.id, plan.revision))}>
          <label>Review run ID<Input name="source_run_id" autoComplete="off" spellCheck={false} maxLength={36}
            pattern="[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}" required /></label>
        </ScopedForm>
      </RegistryCard>
      <RegistryCard title="Open a saved plan">
        <form className="workspace-form" onSubmit={openPlan}>
          <label>Migration plan ID<Input name="plan" autoComplete="off" spellCheck={false} maxLength={36} required
            aria-invalid={Boolean(error)} aria-describedby={error ? "plan-id-error" : undefined}
            onChange={() => setError("")} /></label>
          {error && <p id="plan-id-error" className="registry-error" role="alert">{error}</p>}
          <Button className="primary-button" type="submit">Open plan</Button>
        </form>
      </RegistryCard></>}
  </div>;
}
