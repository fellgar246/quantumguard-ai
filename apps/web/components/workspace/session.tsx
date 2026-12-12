"use client";

import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { AppShell } from "../layout/app-shell";
import { AsyncBoundary } from "../shared/async-boundary";
import { Button, Select } from "../ui/primitives";
import { notifySessionChange, sessionChangeChannel, type Session, WorkspaceError, workspaceFailure, workspaceRequest } from "../../src/workspace";

const SessionContext = createContext<Session | null>(null);

export function useWorkspace() {
  const session = useContext(SessionContext);
  if (!session) throw new Error("Workspace context is missing");
  return session;
}

export function handleWorkspaceError(error: unknown) {
  if (error instanceof WorkspaceError && error.status === 401) window.location.replace("/login");
  if (error instanceof WorkspaceError && error.status === 409 && error.message.startsWith("Refresh the active workspace")) {
    window.location.replace("/applications");
  }
  return workspaceFailure(error);
}

export function WorkspaceBoundary({ route, section, children, workspaceLanding = "/applications", restoreLocation = false }: {
  route: string; section: string; children: ReactNode; workspaceLanding?: "/applications" | "/overview" | "/inventory" | "/tls" | "/findings" | "/copilot" | "/approvals" | "/evidence" | "/evaluations" | "/audit";
  restoreLocation?: boolean;
}) {
  const [session, setSession] = useState<Session | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const content = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const abort = new AbortController();
    const conceal = () => { if (content.current) content.current.hidden = true; };
    const revalidate = () => { conceal(); window.location.replace(workspaceLanding); };
    const restore = (event: PageTransitionEvent) => {
      if (!event.persisted) return;
      conceal();
      if (restoreLocation) window.location.reload();
      else window.location.replace(workspaceLanding);
    };
    const channel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel(sessionChangeChannel) : null;
    channel?.addEventListener("message", revalidate);
    window.addEventListener("pagehide", conceal);
    window.addEventListener("pageshow", restore);
    workspaceRequest<Session>("auth/me", { signal: abort.signal }).then(setSession, (error) => {
      if (!abort.signal.aborted) setMessage(handleWorkspaceError(error));
    });
    return () => {
      abort.abort();
      channel?.close();
      window.removeEventListener("pagehide", conceal);
      window.removeEventListener("pageshow", restore);
    };
  }, [restoreLocation, workspaceLanding]);

  async function transition(action: "workspace" | "logout", organization?: string) {
    if (!session || busy) return;
    setBusy(true);
    setMessage("");
    try {
      await workspaceRequest(`auth/${action}`, {
        method: "POST", session, body: organization ? { organization_id: organization } : undefined,
      });
      notifySessionChange();
      window.location.replace(action === "logout" ? "/login" : workspaceLanding);
    } catch (error) {
      setMessage(handleWorkspaceError(error));
      setBusy(false);
    }
  }

  if (!session) return <main className="session-loading"><AsyncBoundary status={message ? "failed" : "loading"} message={message || "Checking your session."} /></main>;

  return <div ref={content}>
    <AppShell activeRoute={route} section={section} workspace={session.active.name}
      scansAvailable={session.active.role !== "viewer"} controls={<>
      <Select aria-label="Active organization" value={session.active.organization_id} disabled={busy}
        onChange={(event) => { void transition("workspace", event.target.value); }}>
        {session.workspaces.map((org) => <option key={org.organization_id} value={org.organization_id}>{org.name}</option>)}
      </Select>
      <Button onClick={() => { void transition("logout"); }} disabled={busy}>Sign out</Button>
    </>}>
      {message && <AsyncBoundary status="failed" message={message} />}
      {busy ? <AsyncBoundary status="loading" message="Updating your session." /> :
        <SessionContext.Provider value={session}>{children}</SessionContext.Provider>}
    </AppShell>
  </div>;
}
