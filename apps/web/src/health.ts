export function isReady(payload: unknown): boolean {
  return typeof payload === "object" && payload !== null && "status" in payload && payload.status === "ready";
}

export function safeProblem(payload: unknown): { code: "database_unavailable" | "api_unavailable"; correlation?: string } {
  if (typeof payload !== "object" || payload === null || !("code" in payload) || payload.code !== "database_unavailable") {
    return { code: "api_unavailable" };
  }
  const id = "correlation_id" in payload ? payload.correlation_id : undefined;
  const correlation = typeof id === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id)
    ? id
    : undefined;
  return { code: "database_unavailable", correlation };
}
