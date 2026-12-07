package tlscontract

import (
	"crypto/tls"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// This predicate models the approved fixture scope. It has no resolver, socket or database access.
type fixtureBinding struct {
	organization, application, endpoint, grant string
	host, profile, bundle                      string
	destination                                netip.AddrPort
	expires                                    time.Time
}

func fixtureScope(binding, current fixtureBinding, now time.Time, active bool, answers []netip.Addr) string {
	if !active || !now.Before(current.expires) {
		return "authorization_inactive"
	}
	if binding != current || binding.bundle == "" || !strings.HasSuffix(binding.host, ".test") || !binding.destination.IsValid() || binding.destination.Port() == 0 {
		return "scope_mismatch"
	}
	if len(answers) == 0 {
		return "resolution_unavailable"
	}
	if !binding.destination.Addr().IsLoopback() || slices.ContainsFunc(answers, func(address netip.Addr) bool { return !address.IsLoopback() }) {
		return "address_policy"
	}
	if slices.ContainsFunc(answers, func(address netip.Addr) bool { return address != binding.destination.Addr() }) {
		return "scope_mismatch"
	}
	return ""
}

func TestFixtureScopeRevalidation(t *testing.T) {
	_, root := issueIdentity(t)
	evidence := fixtureEvidence(tls.X25519, root)
	loopback := netip.MustParseAddr("127.0.0.1")
	now := time.Now().UTC()
	approved := fixtureBinding{
		organization: "tenant-a", application: "app-a", endpoint: "endpoint-a", grant: "grant-a",
		host: "service.test", profile: evidence.Profile, bundle: evidence.TrustBundle,
		destination: netip.AddrPortFrom(loopback, 8443), expires: now.Add(time.Minute),
	}
	if reason := fixtureScope(approved, approved, now, true, []netip.Addr{loopback}); reason != "" {
		t.Fatalf("authorized fixture was denied: %s", reason)
	}
	for _, tc := range []struct {
		name, reason string
		change       func(*fixtureBinding)
		active       bool
		answers      []netip.Addr
	}{
		{"foreign_workspace", "scope_mismatch", func(b *fixtureBinding) { b.organization = "tenant-b" }, true, []netip.Addr{loopback}},
		{"foreign_application", "scope_mismatch", func(b *fixtureBinding) { b.application = "app-b" }, true, []netip.Addr{loopback}},
		{"foreign_endpoint", "scope_mismatch", func(b *fixtureBinding) { b.endpoint = "endpoint-b" }, true, []netip.Addr{loopback}},
		{"replaced_grant", "scope_mismatch", func(b *fixtureBinding) { b.grant = "grant-b" }, true, []netip.Addr{loopback}},
		{"changed_port", "scope_mismatch", func(b *fixtureBinding) { b.destination = netip.AddrPortFrom(loopback, 443) }, true, []netip.Addr{loopback}},
		{"changed_host", "scope_mismatch", func(b *fixtureBinding) { b.host = "different.test" }, true, []netip.Addr{loopback}},
		{"changed_profile", "scope_mismatch", func(b *fixtureBinding) { b.profile = "tls13-x25519mlkem768-v1" }, true, []netip.Addr{loopback}},
		{"changed_trust", "scope_mismatch", func(b *fixtureBinding) { b.bundle = "other" }, true, []netip.Addr{loopback}},
		{"expired_grant", "authorization_inactive", func(b *fixtureBinding) { b.expires = now }, true, []netip.Addr{loopback}},
		{"revoked_grant", "authorization_inactive", nil, false, []netip.Addr{loopback}},
		{"empty_resolution", "resolution_unavailable", nil, true, nil},
		{"changed_resolution", "scope_mismatch", nil, true, []netip.Addr{netip.MustParseAddr("127.0.0.2")}},
		{"extra_address", "scope_mismatch", nil, true, []netip.Addr{loopback, netip.MustParseAddr("127.0.0.2")}},
		{"prohibited_address", "address_policy", nil, true, []netip.Addr{loopback, netip.MustParseAddr("169.254.1.1")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := approved
			if tc.change != nil {
				tc.change(&current)
			}
			reason := fixtureScope(approved, current, now, tc.active, tc.answers)
			if reason != tc.reason {
				t.Fatalf("authorization = %q, want denial %q", reason, tc.reason)
			}
			result := evidence
			result.Outcome, result.Reason = "blocked", &reason
			logEvidence(t, result)
		})
	}
}
