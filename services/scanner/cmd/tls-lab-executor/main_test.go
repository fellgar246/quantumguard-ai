package main

import (
	"net"
	"testing"
)

func TestIsolationChecks(t *testing.T) {
	lo := net.Interface{Flags: net.FlagUp | net.FlagLoopback}
	if !onlyActiveLoopback([]net.Interface{lo, {}}) {
		t.Fatal("inactive interfaces should not make loopback sandbox unusable")
	}
	if onlyActiveLoopback([]net.Interface{lo, {Flags: net.FlagUp}}) || onlyActiveLoopback(nil) {
		t.Fatal("expected to reject a missing loopback or an active non-loopback interface")
	}
	if !dnsOnly("hosts: dns # lab resolver\n") || dnsOnly("hosts: files dns\n") || dnsOnly("hosts: dns\nhosts: files\n") {
		t.Fatal("expected one DNS-only lookup rule with no hosts-file fallback")
	}
}
