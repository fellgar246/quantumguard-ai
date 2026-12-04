import { isReady, safeProblem } from "../../../src/health";
import { apiOrigin } from "../../../src/api-origin";

export async function GET() {
  const headers = { "Cache-Control": "no-store" };
  try {
    const result = await fetch(new URL("/health/ready", apiOrigin()), {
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
