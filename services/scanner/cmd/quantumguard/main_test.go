package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"quantumguard/scanner/internal/inventory"
)

func TestCLIPartialAndExclusiveOutput(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "first.go"), []byte("package example\nimport \"crypto/aes\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "invalid.go"), []byte("package example\nimport private-source-sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	output := filepath.Join(t.TempDir(), "report.json")
	args := []string{"scan", "--path", root, "--format", "json", "--output", output}
	if code := run(t.Context(), args, &stdout, &stderr); code != 3 {
		t.Fatalf("expected partial exit, got %d", code)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var report inventory.Report
	if err := json.Unmarshal(data, &report); err != nil || report.Status != "partial" || report.Coverage.FilesAnalyzed != 1 {
		t.Fatal("the output file does not contain the expected partial report")
	}
	if stdout.Len() != 0 || stderr.Len() != 0 || bytes.Contains(data, []byte("private-source-sentinel")) {
		t.Fatal("unexpected output or unredacted source")
	}
	if code := run(t.Context(), args, &stdout, &stderr); code != 2 {
		t.Fatalf("an existing output should produce a policy exit, got %d", code)
	}
	if after, err := os.ReadFile(output); err != nil || !bytes.Equal(data, after) {
		t.Fatal("the existing report was changed")
	}
}

func TestCLIPolicyAndOperationalExits(t *testing.T) {
	root := t.TempDir()
	private := "private-argument-sentinel"
	for _, test := range []struct {
		args []string
		code int
	}{
		{[]string{"scan", "--path", filepath.Join(root, private)}, 2},
		{[]string{"scan", "--path", root, "--" + private}, 2},
		{[]string{"scan", "--path", root, "--output", filepath.Join(root, "fresh.json")}, 2},
		{[]string{"scan", "--path", root, "--timeout", "121s"}, 2},
		{[]string{"scan", "--path", root, "--timeout", "1ns"}, 1},
	} {
		var out, err bytes.Buffer
		if code := run(t.Context(), test.args, &out, &err); code != test.code || out.Len() != 0 || strings.Contains(err.String(), private) {
			t.Fatalf("unexpected policy result: exit %d", code)
		}
	}
}
