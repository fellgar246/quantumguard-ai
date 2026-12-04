export function apiOrigin() {
  const origin = new URL(process.env.QG_API_ORIGIN ?? "http://127.0.0.1:58000");
  if (origin.protocol !== "http:" || !["127.0.0.1", "localhost", "api"].includes(origin.hostname)
    || origin.username || origin.password) throw new Error("Invalid local API origin");
  return origin.origin;
}

export const sessionCookies = ["__Host-qg_session", "qg_session_local"] as const;
