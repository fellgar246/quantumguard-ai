export type Role = "admin" | "analyst" | "viewer";
export type Organization = { organization_id: string; name: string; role: Role };
export type Session = { active: Organization; workspaces: Organization[]; user_id: string; expires_at: string; csrf_token: string };
export type Application = {
  id: string; name: string; owner: string; environment: string; criticality: string;
  sensitivity: string; confidentiality_until: string;
};
export type Repository = { id: string; name: string };
export type Endpoint = { id: string; host: string; port: number };
export type GrantScope = { kind: "repository"; repository_id: string; snapshot: string } | { kind: "endpoint"; endpoint_id: string };
export type Authorization = { id: string; status: "active" | "expired" | "revoked"; expires_at: string; revoked_at: string | null; scope: GrantScope };
export type Member = { user_id: string; role: Role; active: boolean };
export type Page<T> = { items: T[]; next_cursor: string | null };

export class WorkspaceError extends Error {
  constructor(readonly status: number, detail: string) {
    super(detail);
  }
}

type RequestOptions = {
  method?: "POST" | "PATCH"; body?: object; session?: Session; signal?: AbortSignal; idempotencyKey?: string;
};

export async function workspaceResponse(path: string, options: RequestOptions = {}): Promise<Response> {
  const headers = new Headers();
  if (options.session) {
    headers.set("x-qg-workspace", options.session.active.organization_id);
    if (options.method) headers.set("x-qg-csrf", options.session.csrf_token);
  }
  if (path === "auth/login") headers.set("x-qg-login", "1");
  if (options.idempotencyKey) headers.set("Idempotency-Key", options.idempotencyKey);
  if (options.body) headers.set("Content-Type", "application/json");
  const response = await fetch(`/api/workspace/${path}`, {
    method: options.method ?? "GET", headers, signal: options.signal,
    body: options.body === undefined ? undefined : JSON.stringify(options.body), cache: "no-store",
  });
  if (!response.ok) {
    const error: unknown = await response.json().catch(() => null);
    const message = error && typeof error === "object" && "detail" in error && typeof error.detail === "string"
      ? error.detail : "The request could not be completed.";
    throw new WorkspaceError(response.status, message);
  }
  return response;
}

export async function workspaceRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const response = await workspaceResponse(path, options);
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

export function workspaceFailure(error: unknown) {
  return error instanceof WorkspaceError ? error.message : "Unable to reach the workspace service. Try again.";
}

export const sessionChangeChannel = "qg-session-change";

export function notifySessionChange() {
  if (typeof BroadcastChannel === "undefined") return;
  const channel = new BroadcastChannel(sessionChangeChannel);
  channel.postMessage("changed");
  channel.close();
}
