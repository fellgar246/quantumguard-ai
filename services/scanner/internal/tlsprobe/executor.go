// Package tlsprobe runs individual TLS handshakes in an isolated loopback lab.
package tlsprobe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	ClassicalProfile = "tls13-x25519-v1"
	HybridProfile    = "tls13-x25519mlkem768-v1"
	fixtureAddress   = "127.0.0.1"
	connectBudget    = 2 * time.Second
	handshakeBudget  = 2 * time.Second
)

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type Config struct {
	Resolver netip.AddrPort    `json:"resolver"`
	Targets  map[string]uint16 `json:"targets"`
}

type Executor struct {
	config Config
	roots  *x509.CertPool
	bundle string
}

type request struct {
	Host      string    `json:"host"`
	Port      uint16    `json:"port"`
	Address   string    `json:"address"`
	Profile   string    `json:"profile_id"`
	Bundle    string    `json:"trust_bundle_id"`
	ExpiresAt time.Time `json:"authorization_expires_at"`
	DialUntil time.Time `json:"dial_permit_expires_at"`
}

type reply struct {
	State    string    `json:"state"`
	Reason   string    `json:"reason,omitempty"`
	Evidence *Evidence `json:"evidence,omitempty"`
}

func TrustBundleID(root *x509.Certificate) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(root.Raw))
}

func NewExecutor(config Config, root *x509.Certificate) (*Executor, error) {
	if config.Resolver.Addr().String() != fixtureAddress || config.Resolver.Port() == 0 || len(config.Targets) == 0 || len(config.Targets) > 32 || !root.IsCA {
		return nil, errors.New("invalid TLS lab config")
	}
	for host, port := range config.Targets {
		if !validName(host) || port == 0 {
			return nil, errors.New("invalid TLS lab target")
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return &Executor{config: config, roots: roots, bundle: TrustBundleID(root)}, nil
}

// Serve waits for one request at a time on the operator-owned Unix socket.
func (e *Executor) Serve(listener *net.UnixListener) error {
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return err
		}
		e.handle(conn)
	}
}

func (e *Executor) handle(conn *net.UnixConn) {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return
	}
	decoder := json.NewDecoder(io.LimitReader(conn, 2048))
	decoder.DisallowUnknownFields()
	encoder := json.NewEncoder(conn)
	var input request
	if decoder.Decode(&input) != nil {
		return
	}
	group, ok := profileGroup(input.Profile)
	if !ok || input.Bundle != e.bundle || input.Address != fixtureAddress || input.Port == 0 || e.config.Targets[input.Host] != input.Port {
		_ = encoder.Encode(reply{State: "blocked", Reason: "scope_mismatch"})
		return
	}

	now := time.Now()
	deadline := now.Add(connectBudget)
	if !now.Before(input.DialUntil) || input.DialUntil.After(deadline) {
		_ = encoder.Encode(reply{State: "blocked", Reason: "authorization_inactive"})
		return
	}
	deadline = input.DialUntil
	if input.ExpiresAt.Before(deadline) {
		deadline = input.ExpiresAt
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	reason := e.resolve(ctx, input.Host)
	if !time.Now().Before(input.ExpiresAt) {
		reason = "authorization_inactive"
	} else if reason == "" && ctx.Err() != nil {
		reason = "resolution_unavailable"
	}
	if reason != "" {
		_ = encoder.Encode(reply{State: "blocked", Reason: reason})
		return
	}

	address := netip.AddrPortFrom(netip.MustParseAddr(fixtureAddress), input.Port)
	// The dial is pinned to the validated numeric address. The DNS name is for TLS identity only.
	raw, dialErr := (&net.Dialer{}).DialContext(ctx, "tcp4", address.String())
	if raw != nil {
		defer raw.Close()
	}
	if err := encoder.Encode(reply{State: "dial_finished"}); err != nil {
		return
	}
	evidence := NewEvidence(input.Profile, e.bundle)
	config := &tls.Config{
		ServerName: input.Host, RootCAs: e.roots, MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group},
	}
	if dialErr != nil {
		evidence.RecordFailure(dialErr, config)
	} else {
		handshakeCtx, stop := context.WithTimeout(context.Background(), handshakeBudget)
		defer stop()
		client := tls.Client(raw, config)
		if err := client.HandshakeContext(handshakeCtx); err != nil {
			evidence.RecordFailure(err, config)
		} else {
			evidence.RecordVerified(client.ConnectionState(), group)
		}
	}
	evidence.ObservedAt = time.Now().UTC()
	_ = encoder.Encode(reply{State: "result", Evidence: &evidence})
}

func (e *Executor) resolve(ctx context.Context, name string) string {
	resolver := net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, e.config.Resolver.String())
		},
	}
	answers, err := resolver.LookupNetIP(ctx, "ip", name+".")
	if err != nil || len(answers) == 0 {
		return "resolution_unavailable"
	}
	for _, address := range answers {
		if !address.Is4() || !address.IsLoopback() {
			return "address_policy"
		}
	}
	for _, address := range answers {
		if address.String() != fixtureAddress {
			return "scope_mismatch"
		}
	}
	return ""
}

func validName(name string) bool {
	if len(name) > 253 || !strings.HasSuffix(name, ".test") {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func profileGroup(profile string) (tls.CurveID, bool) {
	switch profile {
	case ClassicalProfile:
		return tls.X25519, true
	case HybridProfile:
		return tls.X25519MLKEM768, true
	default:
		return 0, false
	}
}
