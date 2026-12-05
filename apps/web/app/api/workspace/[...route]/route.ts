import type { NextRequest } from "next/server";
import { apiOrigin, sessionCookies } from "../../../../src/api-origin";

const uuid = "[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}";
const routes: Record<string, RegExp> = {
  GET: new RegExp(`^(?:auth/me|memberships|applications(?:/${uuid}(?:/(?:repositories|endpoints|authorizations|inventory))?)?|scans(?:/${uuid}(?:/evidence)?)?)$`),
  POST: new RegExp(`^(?:auth/(?:login|logout|workspace)|memberships|applications(?:/${uuid}/(?:repositories|endpoints))?|authorizations(?:/${uuid}/revoke)?|scans(?:/${uuid}/cancel)?)$`),
  PATCH: new RegExp(`^(?:applications|memberships)/${uuid}$`),
};
const scanLocation = new RegExp(`^/api/v1/scans/(${uuid})$`);
const maxBody = 16_384;
const privateHeaders = { "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" };

function error(status: number, code: string, detail: string) {
  return Response.json({ code, detail }, { status, headers: privateHeaders });
}

async function jsonBody(request: NextRequest) {
  if (!request.body) return undefined;
  const reader = request.body.getReader();
  let size = 0;
  let value = "";
  const decoder = new TextDecoder("utf-8", { fatal: true });
  try {
    for (;;) {
      const part = await reader.read();
      if (part.done) return value + decoder.decode();
      size += part.value.length;
      if (size > maxBody) throw new RangeError("Request too large");
      value += decoder.decode(part.value, { stream: true });
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  }
}

async function forward(request: NextRequest, context: RouteContext<"/api/workspace/[...route]">) {
  const route = (await context.params).route.join("/");
  if (!routes[request.method]?.test(route)) return error(404, "not_found", "The requested resource was not found.");
  const headers = new Headers({ Accept: "application/json, application/problem+json" });
  for (const name of ["origin", "content-type", "x-qg-csrf", "x-qg-workspace", "x-qg-login"]) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  const createsScan = request.method === "POST" && route === "scans";
  if (createsScan) {
    const key = request.headers.get("Idempotency-Key");
    if (key !== null) headers.set("Idempotency-Key", key);
  }
  const cookies = sessionCookies.flatMap((name) => {
    const item = request.cookies.get(name);
    return item && /^[A-Za-z0-9_-]{43}$/.test(item.value) ? [`${name}=${item.value}`] : [];
  });
  if (cookies.length) headers.set("Cookie", cookies.join("; "));

  let body: string | undefined;
  try {
    body = request.method === "GET" ? undefined : await jsonBody(request);
  } catch (cause) {
    return cause instanceof RangeError ? error(413, "request_too_large", "The request is too large.")
      : error(400, "invalid_body", "The request could not be read.");
  }
  try {
    const upstream = new URL(`/api/v1/${route}`, apiOrigin());
    upstream.search = request.nextUrl.search;
    const result = await fetch(upstream, {
      method: request.method, headers, body, cache: "no-store", redirect: "error",
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(10_000)]),
    });
    const responseHeaders = new Headers(privateHeaders);
    for (const name of ["content-type", "retry-after", "x-correlation-id"]) {
      const value = result.headers.get(name);
      if (value) responseHeaders.set(name, value);
    }
    if (createsScan && result.status === 202) {
      const location = scanLocation.exec(result.headers.get("location") ?? "");
      if (location) responseHeaders.set("Location", `/api/workspace/scans/${location[1]}`);
    }
    for (const cookie of result.headers.getSetCookie()) {
      if (sessionCookies.some((name) => cookie.startsWith(`${name}=`))) responseHeaders.append("Set-Cookie", cookie);
    }
    return new Response(result.body, { status: result.status, headers: responseHeaders });
  } catch {
    return error(503, "api_unavailable", "The workspace service is temporarily unavailable.");
  }
}

export const GET = forward;
export const POST = forward;
export const PATCH = forward;
