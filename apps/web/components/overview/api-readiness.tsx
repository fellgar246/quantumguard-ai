"use client";

import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { Activity } from "lucide-react";
import { useState } from "react";
import { isReady, safeProblem } from "../../src/health";
import type { Status } from "../../src/status";
import { Button } from "../ui/primitives";
import { AsyncBoundary } from "../shared/async-boundary";

async function readHealth({ signal }: { signal: AbortSignal }) {
  try {
    const response = await fetch("/api/health", { signal, cache: "no-store" });
    const body: unknown = await response.json();
    if (!response.ok) {
      const problem = safeProblem(body);
      return {
        status: "failed" as const,
        message: problem.code === "database_unavailable" ? "PostgreSQL is unavailable." : "Readiness could not be checked.",
        reference: body !== null && typeof body === "object" && "correlation" in body
          ? safeProblem({ code: problem.code, correlation_id: body.correlation }).correlation
          : undefined,
      };
    }
    return isReady(body)
      ? { status: "ready" as const, message: "The local PostgreSQL check passed." }
      : { status: "unknown" as const, message: "The API returned an unrecognized readiness response." };
  } catch {
    return { status: "failed" as const, message: "Readiness could not be checked." };
  }
}

function ReadinessControl() {
  const query = useQuery({
    queryKey: ["local-api-readiness"],
    queryFn: readHealth,
    enabled: false,
    retry: false,
    refetchOnWindowFocus: false,
  });
  const status: Status = query.isFetching ? (query.data ? "refreshing" : "loading") : query.data?.status ?? "unknown";
  const message = query.isFetching ? "Checking local readiness." : query.data?.message ?? "API readiness has not been checked.";
  return (
    <div className="readiness-control">
      <AsyncBoundary status={status} message={message}>
        {query.data?.reference && !query.isFetching ? <code>Reference {query.data.reference}</code> : null}
      </AsyncBoundary>
      <Button onClick={() => void query.refetch()} disabled={query.isFetching}>
        <Activity size={16} aria-hidden="true" />Check API
      </Button>
    </div>
  );
}

export function ApiReadiness() {
  const [client] = useState(() => new QueryClient());
  return <QueryClientProvider client={client}><ReadinessControl /></QueryClientProvider>;
}
