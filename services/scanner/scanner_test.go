package scanner

import (
	"runtime"
	"testing"
)

func TestToolchain(t *testing.T) {
	if runtime.Version() != "go1.26.11" {
		t.Fatalf("expected pinned Go 1.26.11, got %s", runtime.Version())
	}
}
