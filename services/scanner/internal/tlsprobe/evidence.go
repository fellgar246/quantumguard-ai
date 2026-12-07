package tlsprobe

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"runtime"
	"time"
)

type namedGroup struct {
	ID   tls.CurveID `json:"id"`
	Name string      `json:"name"`
}

type negotiation struct {
	Protocol string      `json:"protocol"`
	Cipher   string      `json:"cipher_suite"`
	Group    *namedGroup `json:"group"`
}

type certificateSummary struct {
	Signature string    `json:"signature_algorithm"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

type Evidence struct {
	Version        string               `json:"schema_version"`
	Source         string               `json:"source"`
	ObservedAt     time.Time            `json:"observed_at"`
	Profile        string               `json:"profile_id"`
	TrustBundle    string               `json:"trust_bundle_id"`
	Runtime        string               `json:"runtime"`
	Outcome        string               `json:"outcome"`
	Reason         *string              `json:"reason"`
	Negotiation    *negotiation         `json:"negotiation"`
	Key            string               `json:"key_establishment"`
	Capability     string               `json:"profile_capability"`
	Trust          string               `json:"certificate_trust"`
	Identity       string               `json:"server_identity"`
	Authentication string               `json:"handshake_authentication"`
	Chain          []certificateSummary `json:"certificate_chain"`
}

func NewEvidence(profile, bundle string) Evidence {
	return Evidence{
		Version: "1", Source: "fixture", ObservedAt: time.Now().UTC(), Profile: profile,
		TrustBundle: bundle, Runtime: runtime.Version(),
		Key: "unknown", Capability: "unknown", Trust: "unknown", Identity: "unknown", Authentication: "unknown",
		Chain: []certificateSummary{},
	}
}

func (e *Evidence) RecordVerified(state tls.ConnectionState, offered tls.CurveID) {
	e.Outcome, e.Trust, e.Identity = "verified", "verified", "verified"
	e.Negotiation = &negotiation{Protocol: tls.VersionName(state.Version), Cipher: tls.CipherSuiteName(state.CipherSuite)}
	switch state.CurveID {
	case tls.X25519:
		e.Key = "classical_observed"
	case tls.X25519MLKEM768:
		e.Key = "confirmed_hybrid"
	}
	if e.Key != "unknown" {
		e.Negotiation.Group = &namedGroup{ID: state.CurveID, Name: state.CurveID.String()}
		e.Capability = "not_observed"
		if state.CurveID == offered {
			e.Capability = "confirmed"
		}
	}
	chain := state.VerifiedChains[0]
	for _, cert := range chain[:min(len(chain), 8)] {
		e.Chain = append(e.Chain, certificateSummary{cert.SignatureAlgorithm.String(), cert.NotBefore.UTC(), cert.NotAfter.UTC()})
	}
}

func (e *Evidence) RecordFailure(err error, config *tls.Config) {
	e.Outcome = "inconclusive"
	reason := "handshake_failed"
	var certError *tls.CertificateVerificationError
	var netError net.Error
	switch {
	case errors.As(err, &certError) && len(certError.UnverifiedCertificates) > 0:
		reason = "certificate_verification_failed"
		leaf := certError.UnverifiedCertificates[0]
		intermediates := x509.NewCertPool()
		for _, cert := range certError.UnverifiedCertificates[1:] {
			intermediates.AddCert(cert)
		}
		e.Trust, e.Identity = "verified", "verified"
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: config.RootCAs, Intermediates: intermediates}); err != nil {
			e.Trust = "failed"
		}
		if err := leaf.VerifyHostname(config.ServerName); err != nil {
			e.Identity = "failed"
		}
		if e.Trust == "verified" && e.Identity == "verified" {
			// The combined standard check was authoritative for the failed connection.
			e.Trust = "failed"
		}
	case errors.As(err, &netError) && netError.Timeout():
		reason = "timeout"
	}
	e.Reason = &reason
}
