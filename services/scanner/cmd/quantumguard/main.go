package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"quantumguard/scanner/internal/inventory"
)

const usage = "usage: quantumguard scan --path DIRECTORY [--format json] [--output FILE|-] [--timeout 120s]"

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if len(args) == 0 || args[0] != "scan" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("path", "", "local snapshot directory")
	format := flags.String("format", "json", "report format")
	output := flags.String("output", "-", "new output file or standard output")
	timeout := flags.Duration("timeout", inventory.MaxTimeout, "maximum scan duration")
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, usage)
		return 0
	} else if err != nil || flags.NArg() != 0 || *path == "" || *format != "json" || *output == "" || *timeout <= 0 || *timeout > inventory.MaxTimeout {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	// Allow time to serialize a partial result, then terminate even if I/O is stuck.
	watchdog := time.AfterFunc(*timeout+time.Second, func() { os.Exit(1) })
	defer watchdog.Stop()

	var parent *os.Root
	if *output != "-" {
		var err error
		parent, err = outputParent(*path, *output)
		if err != nil {
			fmt.Fprintln(stderr, "output must be a new file outside the snapshot")
			return 2
		}
		defer parent.Close()
		if _, err := parent.Lstat(filepath.Base(*output)); !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stderr, "output must be a new file outside the snapshot")
			return 2
		}
	}

	report, err := inventory.Scan(ctx, *path, *timeout)
	if err != nil {
		fmt.Fprintln(stderr, err)
		if errors.Is(err, inventory.ErrInvalidRoot) {
			return 2
		}
		return 1
	}
	if parent == nil {
		if err := json.NewEncoder(stdout).Encode(report); err != nil {
			fmt.Fprintln(stderr, "could not write the scan report")
			return 1
		}
	} else if err := writeReport(parent, filepath.Base(*output), report); err != nil {
		fmt.Fprintln(stderr, "could not create or write the scan report")
		if errors.Is(err, os.ErrExist) {
			return 2
		}
		return 1
	}
	if report.Status == "partial" {
		return 3
	}
	return 0
}

func outputParent(input, output string) (*os.Root, error) {
	root, err := resolved(input)
	if err != nil {
		return nil, err
	}
	parent, err := resolved(filepath.Dir(output))
	if err != nil {
		return nil, err
	}
	relative, err := filepath.Rel(root, parent)
	if err != nil || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))) {
		return nil, errors.New("output is inside the snapshot")
	}
	if name := filepath.Base(output); name == "." || name == ".." || name == string(filepath.Separator) {
		return nil, errors.New("invalid output name")
	}
	return os.OpenRoot(parent)
}

func resolved(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(absolute)
}

func writeReport(parent *os.Root, name string, report inventory.Report) error {
	temporary := ".quantumguard-" + rand.Text()
	file, err := parent.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer parent.Remove(temporary)
	writeErr := json.NewEncoder(file).Encode(report)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	// Publish only the complete file and keep any destination that appeared meanwhile.
	return parent.Link(temporary, name)
}
