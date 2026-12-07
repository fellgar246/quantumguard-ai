package tlscontract

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"quantumguard/scanner/internal/tlsprobe"
)

func TestLoopbackEvidence(t *testing.T) {
	certificate, root := issueIdentity(t)
	_, unrelatedRoot := issueIdentity(t)
	for _, tc := range []struct {
		name, host           string
		client, server       tls.CurveID
		root                 *x509.Certificate
		outcome, reason      string
		key, trust, identity string
	}{
		{"classical", "service.test", tls.X25519, tls.X25519, root, "verified", "", "classical_observed", "verified", "verified"},
		{"hybrid", "service.test", tls.X25519MLKEM768, tls.X25519MLKEM768, root, "verified", "", "confirmed_hybrid", "verified", "verified"},
		{"wrong_ca", "service.test", tls.X25519, tls.X25519, unrelatedRoot, "inconclusive", "certificate_verification_failed", "unknown", "failed", "verified"},
		{"wrong_name", "different.test", tls.X25519, tls.X25519, root, "inconclusive", "certificate_verification_failed", "unknown", "verified", "failed"},
		{"both_invalid", "different.test", tls.X25519, tls.X25519, unrelatedRoot, "inconclusive", "certificate_verification_failed", "unknown", "failed", "failed"},
		{"hybrid_without_fallback", "service.test", tls.X25519MLKEM768, tls.X25519, root, "inconclusive", "handshake_failed", "unknown", "unknown", "unknown"},
		{"timeout", "service.test", tls.X25519, 0, root, "inconclusive", "timeout", "unknown", "unknown", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address, receivedSNI := serveFixture(t, certificate, tc.server)
			roots := x509.NewCertPool()
			roots.AddCert(tc.root)
			config := &tls.Config{
				ServerName: tc.host, RootCAs: roots, MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tc.client},
			}
			deadline := 5 * time.Second
			if tc.server == 0 {
				deadline = 200 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), deadline)
			defer cancel()
			result := fixtureEvidence(tc.client, tc.root)
			binding := fixtureBinding{
				organization: "tenant-a", application: "app-a", endpoint: "endpoint-a", grant: "grant-a",
				host: tc.host, profile: result.Profile, bundle: result.TrustBundle,
				destination: address, expires: time.Now().Add(deadline),
			}
			if reason := fixtureScope(binding, binding, time.Now(), true, []netip.Addr{address.Addr()}); reason != "" {
				t.Fatalf("fixture scope denied connection: %s", reason)
			}
			connection, err := (&tls.Dialer{Config: config}).DialContext(ctx, "tcp4", binding.destination.String())
			if err == nil {
				defer connection.Close()
				state := connection.(*tls.Conn).ConnectionState()
				if !state.HandshakeComplete || state.DidResume || len(state.VerifiedChains) != 1 {
					t.Fatal("expected one verified chain from a fresh handshake")
				}
				if state.CurveID != tc.client {
					t.Fatalf("group = %v, want %v", state.CurveID, tc.client)
				}
				result.RecordVerified(state, tc.client)
			} else {
				result.RecordFailure(err, config)
			}
			if tc.outcome == "verified" {
				select {
				case got := <-receivedSNI:
					if got != tc.host {
						t.Fatalf("SNI = %q, want %q", got, tc.host)
					}
				default:
					t.Fatal("server did not observe SNI")
				}
				if result.Capability != "confirmed" || len(result.Chain) != 2 || result.Authentication != "unknown" {
					t.Fatalf("incorrect profile or authentication evidence: %+v", result)
				}
			} else if result.Negotiation != nil || len(result.Chain) != 0 || result.Capability != "unknown" {
				t.Fatalf("rejected handshake published negotiated evidence: %+v", result)
			}
			var reason string
			if result.Reason != nil {
				reason = *result.Reason
			}
			if result.Outcome != tc.outcome || reason != tc.reason || result.Key != tc.key || result.Trust != tc.trust || result.Identity != tc.identity {
				t.Fatalf("unexpected outcome or evidence for %s: %+v (reason %q, handshake %v)", tc.name, result, reason, err)
			}
			logEvidence(t, result)
		})
	}
}

func TestVerifiedHandshakeWithoutGroupEvidence(t *testing.T) {
	certificate, root := issueIdentity(t)
	address, _ := serveFixture(t, certificate, tls.X25519)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	connection, err := (&tls.Dialer{Config: &tls.Config{
		ServerName: "service.test", RootCAs: roots, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}}).DialContext(ctx, "tcp4", address.String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	state := connection.(*tls.Conn).ConnectionState()
	state.CurveID = 0 // Simulate a runtime that withholds the observation.
	result := fixtureEvidence(tls.X25519, root)
	result.RecordVerified(state, tls.X25519)
	if result.Negotiation.Group != nil || result.Key != "unknown" || result.Capability != "unknown" {
		t.Fatalf("missing group must stay unknown: %+v", result)
	}
	logEvidence(t, result)
}

func fixtureEvidence(group tls.CurveID, root *x509.Certificate) tlsprobe.Evidence {
	profile := tlsprobe.ClassicalProfile
	if group == tls.X25519MLKEM768 {
		profile = tlsprobe.HybridProfile
	}
	return tlsprobe.NewEvidence(profile, tlsprobe.TrustBundleID(root))
}

func serveFixture(t *testing.T, certificate tls.Certificate, group tls.CurveID) (netip.AddrPort, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr).AddrPort()
	stop, done, sni := make(chan struct{}), make(chan struct{}), make(chan string, 1)
	t.Cleanup(func() { close(stop); listener.Close(); <-done })
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		if group == 0 {
			<-stop
			return
		}
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		server := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{group}, SessionTicketsDisabled: true,
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				select {
				case sni <- hello.ServerName:
				default:
				}
				return nil, nil
			},
		})
		_ = server.Handshake()
	}()
	return address, sni
}

func issueIdentity(t *testing.T, names ...string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	if len(names) == 0 {
		names = []string{"service.test"}
	}
	now := time.Now().UTC()
	root := x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		Subject: pkix.Name{CommonName: "QuantumGuard Synthetic Root"},
		IsCA:    true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, rootKey := issueCertificate(t, &root, &root, nil)
	issuer, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf := x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		Subject:  pkix.Name{CommonName: "QuantumGuard Synthetic Service"},
		DNSNames: names, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, leafKey := issueCertificate(t, &leaf, issuer, rootKey)
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, issuer
}

func issueCertificate(t *testing.T, cert, issuer *x509.Certificate, signer ed25519.PrivateKey) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if signer == nil {
		signer = privateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, issuer, publicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der, privateKey
}

func logEvidence(t *testing.T, result tlsprobe.Evidence) {
	t.Helper()
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("tls-evidence %s", data)
}
