import { isReady, safeProblem } from "../../../src/health";

export async function GET() {
  const headers = { "Cache-Control": "no-store" };
  try {
    const origin = new URL(process.env.QG_API_ORIGIN ?? "http://127.0.0.1:58000");
    if (origin.protocol !== "http:" || !["127.0.0.1", "localhost", "api"].includes(origin.hostname)) {
      return Response.json({ status: "failed", code: "api_unavailable" }, { status: 503, headers });
    }
    const result = await fetch(new URL("/health/ready", origin), {
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    const body: unknown = await result.json();
    if (!result.ok) {
      return Response.json({ status: "failed", ...safeProblem(body) }, { status: 503, headers });
    }
    return Response.json({ status: isReady(body) ? "ready" : "unknown" }, { headers });
  } catch {
    return Response.json({ status: "failed", code: "api_unavailable" }, { status: 503, headers });
  }
}
