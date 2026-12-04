//go:build linux || darwin

package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"quantumguard/crypto-registry"
)

func sourceAt(t testing.TB, directory, name string, source []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, name), source, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInventoryIsReproducibleAndUsesImportSemantics(t *testing.T) {
	root := t.TempDir()
	sourceAt(t, root, "synthetic.go", []byte("package demo\n//line private-sentinel.go:450\nimport alias \"crypto/rsa\"\nvar description = \"crypto/md5\"\n"))
	sourceAt(t, root, "second.go", []byte("package demo\nimport \"crypto/rsa\"\n"))
	first, err := Scan(t.Context(), root, MaxTimeout)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Scan(t.Context(), root, MaxTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if first.SnapshotID != second.SnapshotID || first.ConfigHash != second.ConfigHash || !reflect.DeepEqual(first.Evidence, second.Evidence) {
		t.Fatal("normalized scan results differ across reruns")
	}
	if len(first.Evidence) != 2 || first.Evidence[0].EvidenceHash == first.Evidence[1].EvidenceHash {
		t.Fatal("the scanner must retain both distinct import locations")
	}
	if first.Evidence[0].AssetID != first.Evidence[1].AssetID || first.RegistryVersion != "1.0.0" || first.RegistryDigest == "" {
		t.Fatal("imports should share an asset identity and retain registry provenance")
	}
	for _, item := range first.Evidence {
		if item.AlgorithmID != "rsa" || item.UsageLevel != "imported" || item.Operation != "unknown" || item.KeySizeBits != nil || item.LineStart > 3 {
			t.Fatal("an import must not be reported as execution or use an embedded source location")
		}
	}
	sourceAt(t, root, "plain.go", []byte("package demo\n"))
	changed, err := Scan(t.Context(), root, MaxTimeout)
	if err != nil || changed.SnapshotID == first.SnapshotID || len(changed.Evidence) != len(first.Evidence) {
		t.Fatal("changing the processed snapshot should only affect snapshot and evidence identity")
	}
	if changed.Evidence[0].AssetID != first.Evidence[0].AssetID || changed.Evidence[0].EvidenceHash == first.Evidence[0].EvidenceHash {
		t.Fatal("semantic asset ID should persist while evidence is bound to its snapshot")
	}
}

func TestUnsafeInputsAreSkippedAndOutputIsRedacted(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	sentinel := "private-input-sentinel"
	sourceAt(t, outside, "external.go", []byte("package demo\nimport \"crypto/md5\"\n"))
	sourceAt(t, root, sentinel+".go", []byte("package demo\nimport \"crypto/aes\"\n// "+sentinel))
	sourceAt(t, root, "image.go", []byte{0, 1, 2, 3})
	sourceAt(t, root, "oversized.go", bytes.Repeat([]byte{' '}, int(defaultLimits.FileBytes)+1))
	sourceAt(t, root, ".env", []byte(sentinel))
	sourceAt(t, root, "hook.sh", []byte("#!/bin/sh\n: > unexpected-execution\n"))
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	sourceAt(t, filepath.Join(root, ".git"), "ignored.go", []byte("package demo\nimport \"crypto/md5\"\n"))
	if err := os.Symlink(outside, filepath.Join(root, "external")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel+".go", filepath.Join(root, "inside.go")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(outside, "external.go"), filepath.Join(root, "same-inode.go")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "pipe.go"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Scan(t.Context(), root, MaxTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if report.Coverage.FilesAnalyzed != 1 || report.Coverage.FilesSkipped != 8 || len(report.Evidence) != 1 || report.Evidence[0].AlgorithmID != "aes" {
		t.Fatalf("unexpected coverage: %+v", report.Coverage)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{root, outside, sentinel, "unexpected-execution", "external.go", "hook.sh"} {
		if bytes.Contains(encoded, []byte(private)) {
			t.Fatal("report included untrusted paths or contents")
		}
	}
	if _, err := os.Stat(filepath.Join(root, "unexpected-execution")); !os.IsNotExist(err) {
		t.Fatal("fixture hook created an unexpected file")
	}
}

type deadlineParser struct{ ctx context.Context }

func (p deadlineParser) Parse(catalog *registry.Registry, path string, source []byte, remaining int) ([]Evidence, bool, error) {
	results, truncated, err := (goImports{}).Parse(catalog, path, source, remaining)
	<-p.ctx.Done()
	return results, truncated, err
}

func TestForcedDeadlineKeepsUsablePartialCoverage(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"first.go", "second.go"} {
		sourceAt(t, root, name, []byte("package demo\nimport \"crypto/rsa\"\n"))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	report, err := collect(ctx, root, defaultLimits, deadlineParser{ctx})
	if err != nil || report.Status != "partial" || report.Coverage.TraversalComplete || report.Coverage.FilesAnalyzed != 1 {
		t.Fatalf("forced deadline did not produce a usable partial report: %+v, %v", report, err)
	}
	if len(report.Warnings) != 1 || report.Warnings[0].Code != "deadline" {
		t.Fatal("the report did not identify the deadline")
	}
}

func TestByteBudgetStopsWithoutReadingBeyondLimit(t *testing.T) {
	root := t.TempDir()
	source := []byte("package demo\nimport \"crypto/aes\"\n")
	sourceAt(t, root, "first.go", source)
	sourceAt(t, root, "second.go", source)
	configured := defaultLimits
	configured.TotalBytes = int64(len(source))
	report, err := collect(t.Context(), root, configured, goImports{})
	if err != nil || report.Status != "partial" || report.Coverage.FilesAnalyzed != 1 || report.Coverage.BytesRead != configured.TotalBytes {
		t.Fatalf("scan did not honor the byte limit: %+v %v", report, err)
	}
}

func BenchmarkSyntheticFixture(b *testing.B) {
	root := b.TempDir()
	const files, size = 1000, 20 << 20
	header := "package demo\nimport \"crypto/rsa\"\n//"
	for i := range files {
		length := size / files
		if i < size%files {
			length++
		}
		data := header + strings.Repeat(" ", length-len(header))
		sourceAt(b, root, fmt.Sprintf("file-%04d.go", i), []byte(data))
	}
	b.ReportAllocs()
	b.SetBytes(size)
	b.ResetTimer()
	for range b.N {
		report, err := Scan(b.Context(), root, MaxTimeout)
		if err != nil || report.Status != "completed" || report.Coverage.FilesAnalyzed != files || report.Coverage.BytesRead != size {
			b.Fatalf("fixture benchmark did not analyze the complete corpus: %+v %v", report.Coverage, err)
		}
	}
}
