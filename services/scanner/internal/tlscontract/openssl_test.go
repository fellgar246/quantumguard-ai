package tlscontract

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestOpenSSLLoopbackInteroperability(t *testing.T) {
	openssl := os.Getenv("QG_TEST_OPENSSL")
	if openssl == "" {
		t.Skip("set QG_TEST_OPENSSL to an OpenSSL binary with hybrid TLS support")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	version, err := exec.CommandContext(ctx, openssl, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("OpenSSL version: %v: %s", err, version)
	}
	t.Logf("%s %s/%s with %s", runtime.Version(), runtime.GOOS, runtime.GOARCH, strings.TrimSpace(string(version)))

	certificate, root := issueIdentity(t)
	_, otherRoot := issueIdentity(t)
	dir := t.TempDir()
	trusted := filepath.Join(dir, "fixture-root.pem")
	untrusted := filepath.Join(dir, "unrelated-root.pem")
	for filename, certificateDER := range map[string][]byte{trusted: root.Raw, untrusted: otherRoot.Raw} {
		data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
		if err := os.WriteFile(filename, data, 0600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name, clientGroup, ca, verifiedName string
		serverGroup                         tls.CurveID
		verified                            bool
	}{
		{"classical", "X25519", trusted, "service.test", tls.X25519, true},
		{"hybrid", "X25519MLKEM768", trusted, "service.test", tls.X25519MLKEM768, true},
		{"hybrid_incompatible", "X25519MLKEM768", trusted, "service.test", tls.X25519, false},
		{"untrusted_ca", "X25519MLKEM768", untrusted, "service.test", tls.X25519MLKEM768, false},
		{"wrong_name", "X25519MLKEM768", trusted, "different.test", tls.X25519MLKEM768, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			_ = listener.SetDeadline(deadline)
			observations := make(chan tls.CurveID, 1)
			go func() {
				defer close(observations)
				raw, err := listener.AcceptTCP()
				if err != nil {
					return
				}
				defer raw.Close()
				_ = raw.SetDeadline(deadline)
				server := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate},
					MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tc.serverGroup}, SessionTicketsDisabled: true})
				defer server.Close()
				if server.HandshakeContext(ctx) == nil {
					observations <- server.ConnectionState().CurveID
				}
			}()
			output, err := exec.CommandContext(ctx, openssl, "s_client", "-connect", listener.Addr().String(),
				"-tls1_3", "-groups", tc.clientGroup, "-servername", "service.test", "-verify_hostname", tc.verifiedName,
				"-verify_return_error", "-verifyCAfile", tc.ca, "-no-CAfile", "-no-CApath", "-no-CAstore", "-brief").CombinedOutput()
			group, negotiated := <-observations
			if tc.verified {
				if err != nil || !negotiated || group != tc.serverGroup || !strings.Contains(string(output), "Verification: OK") {
					t.Fatalf("expected verified group %v, got %v, OpenSSL: %v: %s", tc.serverGroup, group, err, output)
				}
				t.Logf("verified TLS 1.3 group %v (%d)", group, group)
			} else if ctx.Err() != nil || err == nil || negotiated {
				t.Fatalf("expected an unsuccessful handshake, got group %v, OpenSSL: %v: %s", group, err, output)
			}
		})
	}
}
