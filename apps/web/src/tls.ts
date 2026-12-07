export const tlsProfiles = {
  "tls13-x25519-v1": "Classical",
  "tls13-x25519mlkem768-v1": "Hybrid",
} as const;

export type TLSProfile = keyof typeof tlsProfiles;
export type TLSSelection = Record<TLSProfile, string>;

type Verification = "verified" | "failed" | "unknown";

export type TLSEvidence = {
  source: "fixture" | "authorized_endpoint";
  observed_at: string;
  trust_bundle_id: string;
  runtime: string;
  outcome: "verified" | "inconclusive" | "blocked";
  reason: "authorization_inactive" | "scope_mismatch" | "address_policy" | "resolution_unavailable"
    | "timeout" | "handshake_failed" | "certificate_verification_failed" | null;
  negotiation: {
    protocol: "TLS 1.3";
    cipher_suite: string;
    group: { id: number; name: "X25519" | "X25519MLKEM768" } | null;
  } | null;
  key_establishment: "classical_observed" | "confirmed_hybrid" | "unknown";
  profile_capability: "confirmed" | "not_observed" | "unknown";
  certificate_trust: Verification;
  server_identity: Verification;
  handshake_authentication: "unknown";
  certificate_chain: { signature_algorithm: string; not_before: string; not_after: string }[];
};

export type TLSJob = {
  id: string;
  scope: { application_id: string; endpoint_id: string; authorization_id: string; profile_id: TLSProfile };
  queued_at: string;
  correlation_id: string;
  status: "queued" | "completed" | "blocked" | "failed";
  attempt: {
    finished_at: string;
    evidence: TLSEvidence | null;
    failure_code: "requester_not_permitted" | "authorization_inactive" | "scope_mismatch" | "address_policy"
      | "resolution_unavailable" | "invalid_tls_evidence" | "tls_executor_unavailable" | null;
  } | null;
};

export function tlsComparisonPath(selection: TLSSelection) {
  const query = new URLSearchParams();
  if (selection["tls13-x25519-v1"]) query.set("classical", selection["tls13-x25519-v1"]);
  if (selection["tls13-x25519mlkem768-v1"]) query.set("hybrid", selection["tls13-x25519mlkem768-v1"]);
  return query.size ? `/tls?${query}` : "/tls";
}
