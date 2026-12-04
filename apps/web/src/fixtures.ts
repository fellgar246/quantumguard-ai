export const severities = ["critical", "high", "medium", "low", "unknown"] as const;
export type Severity = (typeof severities)[number];

export interface EvidenceRow {
  id: string;
  title: string;
  application: string;
  location: string;
  severity: Severity;
  evidence: string;
  state: string;
}

const examples = [
  { title: "RSA-2048 key exchange", location: "src/tls/config.ts:42", severity: "critical", evidence: "TLS configuration", state: "simulated" },
  { title: "Static ECDH parameters", location: "config/gateway.yml:19", severity: "high", evidence: "Configuration", state: "partial" },
  { title: "RSA signing certificate", location: "certs/service.pem:1", severity: "high", evidence: "Certificate", state: "simulated" },
  { title: "Legacy signature mode", location: "internal/verify.go:84", severity: "medium", evidence: "Source reference", state: "simulated" },
  { title: "Unversioned crypto provider", location: "config/crypto.yml:28", severity: "medium", evidence: "Configuration", state: "unsupported" },
  { title: "Long-lived certificate", location: "certs/gateway.pem:1", severity: "medium", evidence: "Certificate", state: "stale" },
  { title: "AES-256 storage policy", location: "config/storage.yml:14", severity: "low", evidence: "Configuration", state: "simulated" },
  { title: "Unrecognized cipher configuration", location: "src/provider.ts:67", severity: "unknown", evidence: "Source reference", state: "unknown" },
] satisfies Omit<EvidenceRow, "id" | "application">[];

const applications = [
  "payments-gateway", "identity-service", "artifact-registry", "customer-api",
  "ledger-worker", "webhook-dispatch", "storage-broker", "session-gateway",
  "service-catalog", "archive-agent", "billing-worker", "partner-bridge",
];

export const fixtureEvidence: EvidenceRow[] = Array.from({ length: 32 }, (_, index) => ({
  ...examples[index % examples.length],
  id: `fixture-${index + 1}`,
  application: applications[index % applications.length],
}));

export const riskDistribution = severities.map((severity) => ({
  severity,
  count: fixtureEvidence.filter((item) => item.severity === severity).length,
}));

export const readinessTrend = [
  { month: "Jul", score: 36 }, { month: "Aug", score: 41 },
  { month: "Sep", score: 39 }, { month: "Oct", score: 52 },
  { month: "Nov", score: 55 }, { month: "Dec", score: 68 },
];

export const fixtureSnapshot = { date: "2026-12-01", applications: applications.length, covered: 100, eligible: 120 };
