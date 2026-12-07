package tlscontract

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"quantumguard/scanner/internal/tlsprobe"
)

// This explicitly enabled harness hosts the DNS and TLS services next to the isolated executable.
func TestServeExecutorFixtures(t *testing.T) {
	dir := os.Getenv("QG_TLS_LIVE_FIXTURE")
	if dir == "" {
		t.Skip("isolated executor harness only")
	}
	certificate, root := issueIdentity(t, "service.test", "classical.test", "wrong-ca.test", "guard.test")
	untrusted, _ := issueIdentity(t, "wrong-ca.test")
	targets := make(map[string]uint16)
	answers := make(map[string][]netip.Addr)
	loopback := netip.MustParseAddr("127.0.0.1")
	for _, name := range []string{"service", "classical", "wrong-name", "wrong-ca", "during", "timeout", "guard", "changed", "extra", "prohibited", "ipv6", "missing"} {
		host := name + ".test"
		group := tls.X25519MLKEM768
		presented := certificate
		switch name {
		case "classical":
			group = tls.X25519
		case "wrong-ca":
			presented = untrusted
		case "during", "timeout":
			group = 0
		}
		targets[host] = fixtureListener(t, filepath.Join(dir, name+".accepted"), presented, group)
		answers[host] = []netip.Addr{loopback}
	}
	answers["changed.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.2")}
	answers["extra.test"] = append(answers["extra.test"], netip.MustParseAddr("127.0.0.2"))
	answers["prohibited.test"] = append(answers["prohibited.test"], netip.MustParseAddr("169.254.1.1"))
	answers["ipv6.test"] = append(answers["ipv6.test"], netip.IPv6Loopback())
	answers["missing.test"] = nil
	resolver := fixtureDNS(t, answers)
	writeFixtureJSON(t, dir, "config.json", tlsprobe.Config{Resolver: resolver, Targets: targets})
	if err := os.WriteFile(filepath.Join(dir, "root.der"), root.Raw, 0644); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "executor.sock")
	worker := exec.Command("/lab/tls-lab-executor", "--socket", socket, "--config", filepath.Join(dir, "config.json"), "--root", filepath.Join(dir, "root.der"))
	worker.Stderr = os.Stderr
	if err := worker.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = worker.Process.Kill(); _ = worker.Wait() })
	for deadline := time.Now().Add(5 * time.Second); ; {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("isolated executor did not create its socket")
		}
		time.Sleep(20 * time.Millisecond)
	}
	writeFixtureJSON(t, dir, "manifest.json", struct {
		TrustBundle string            `json:"trust_bundle_id"`
		Targets     map[string]uint16 `json:"targets"`
	}{tlsprobe.TrustBundleID(root), targets})
	// An explicit stop file is written by the verification script when PostgreSQL checks finish.
	for deadline := time.Now().Add(3 * time.Minute); time.Now().Before(deadline); {
		if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("fixture harness timed out")
}

func writeFixtureJSON(t *testing.T, dir, name string, value any) {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path+".tmp", payload, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
}

func fixtureListener(t *testing.T, signal string, certificate tls.Certificate, group tls.CurveID) uint16 {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			raw, err := listener.AcceptTCP()
			if err != nil {
				return
			}
			if err := os.WriteFile(signal, nil, 0644); err != nil {
				t.Error(err)
			}
			if group == 0 {
				// Let the worker commit a revocation while the handshake is still open.
				_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = io.Copy(io.Discard, raw)
			} else {
				_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
				server := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate},
					MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group}, SessionTicketsDisabled: true})
				_ = server.Handshake()
			}
			_ = raw.Close()
		}
	}()
	return listener.Addr().(*net.TCPAddr).AddrPort().Port()
}

func fixtureDNS(t *testing.T, answers map[string][]netip.Addr) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		var buffer [4096]byte
		for {
			n, client, err := conn.ReadFromUDP(buffer[:])
			if err != nil {
				return
			}
			if reply := fixtureDNSReply(buffer[:n], answers); reply != nil {
				_, _ = conn.WriteToUDP(reply, client)
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func fixtureDNSReply(query []byte, answers map[string][]netip.Addr) []byte {
	if len(query) < 17 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return nil
	}
	var labels []string
	position := 12
	for {
		if position >= len(query) {
			return nil
		}
		size := int(query[position])
		position++
		if size == 0 {
			break
		}
		if size > 63 || position+size > len(query) {
			return nil
		}
		labels = append(labels, string(query[position:position+size]))
		position += size
	}
	if position+4 > len(query) || binary.BigEndian.Uint16(query[position+2:position+4]) != 1 {
		return nil
	}
	kind := binary.BigEndian.Uint16(query[position:])
	addresses, found := answers[strings.ToLower(strings.Join(labels, "."))]
	response := append([]byte(nil), query[:position+4]...)
	copy(response[2:12], []byte{0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0})
	if !found {
		response[3] = 0x83
	}
	for _, address := range addresses {
		if (kind == 1 && address.Is4()) || (kind == 28 && address.Is6()) {
			raw := address.AsSlice()
			response[7]++
			response = append(response, 0xc0, 0x0c, 0, byte(kind), 0, 1, 0, 0, 0, 0, 0, byte(len(raw)))
			response = append(response, raw...)
		}
	}
	return response
}
