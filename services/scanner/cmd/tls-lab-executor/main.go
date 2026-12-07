// Command tls-lab-executor runs the TLS fixture probe in a loopback-only sandbox.
package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"

	"quantumguard/scanner/internal/tlsprobe"
)

func main() {
	socket := flag.String("socket", "", "Unix socket in the operator-owned directory")
	config := flag.String("config", "", "Local fixture allowlist and DNS address")
	root := flag.String("root", "", "Synthetic root certificate in DER format")
	flag.Parse()
	if flag.NArg() != 0 || *socket == "" || *config == "" || *root == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := serve(*socket, *config, *root); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func serve(socket, configPath, rootPath string) error {
	if err := checkIsolation(); err != nil {
		return err
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return errors.New("TLS lab config unavailable")
	}
	var config tlsprobe.Config
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return errors.New("invalid TLS lab config")
	}
	der, err := os.ReadFile(rootPath)
	if err != nil {
		return errors.New("synthetic root certificate unavailable")
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		return errors.New("invalid synthetic root certificate")
	}
	executor, err := tlsprobe.NewExecutor(config, root)
	if err != nil {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return errors.New("TLS executor socket unavailable")
	}
	defer listener.Close()
	if err := os.Chmod(socket, 0660); err != nil {
		return errors.New("TLS executor socket permissions unavailable")
	}
	return executor.Serve(listener)
}

func checkIsolation() error {
	interfaces, err := net.Interfaces()
	if err != nil || runtime.GOOS != "linux" || !onlyActiveLoopback(interfaces) {
		return errors.New("TLS executor requires a Linux namespace with only loopback active")
	}
	config, err := os.ReadFile("/etc/nsswitch.conf")
	if err != nil || !dnsOnly(string(config)) {
		return errors.New("TLS executor requires a DNS-only host lookup policy")
	}
	return nil
}

func onlyActiveLoopback(interfaces []net.Interface) bool {
	active := 0
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		if iface.Flags&net.FlagLoopback == 0 {
			return false
		}
		active++
	}
	return active == 1
}

func dnsOnly(config string) bool {
	found := false
	for line := range strings.SplitSeq(config, "\n") {
		line, _, _ = strings.Cut(line, "#")
		key, value, _ := strings.Cut(line, ":")
		if strings.TrimSpace(key) == "hosts" {
			if found || !slices.Equal(strings.Fields(value), []string{"dns"}) {
				return false
			}
			found = true
		}
	}
	return found
}
