package inventory

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"slices"
	"strings"

	"quantumguard/crypto-registry"
)

const pythonVersion = "3.12.16"

var errPythonParser = errors.New("Python parser is unavailable")
var errPythonSyntax = errors.New("Python syntax could not be parsed")
var errPythonLimit = errors.New("Python parser resource limit")

//go:embed python_ast.py
var pythonProgram string

type mixedParser struct{ python *pythonParser }

func (p mixedParser) Parse(catalog *registry.Registry, path string, source []byte, remaining int) ([]Evidence, bool, error) {
	if strings.HasSuffix(path, ".py") {
		return p.python.Parse(catalog, path, source, remaining)
	}
	return (goImports{}).Parse(catalog, path, source, remaining)
}

type pythonParser struct {
	ctx    context.Context
	cancel context.CancelFunc
	child  *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	failed bool
}

type pythonRequest struct {
	Source    []byte `json:"source"`
	Remaining int    `json:"remaining"`
}

type pythonObservation struct {
	Algorithm   string `json:"algorithm"`
	Purpose     string `json:"purpose"`
	Operation   string `json:"operation"`
	Usage       string `json:"usage"`
	KeySizeBits *int   `json:"key_size_bits"`
	Start       int    `json:"start"`
	End         int    `json:"end"`
}

type pythonResponse struct {
	Status    string              `json:"status"`
	Rows      []pythonObservation `json:"rows"`
	Truncated bool                `json:"truncated"`
}

func (p *pythonParser) start() error {
	ctx, cancel := context.WithCancel(p.ctx)
	// The executable, arguments and program are fixed. Only data is sent on stdin.
	cmd := exec.CommandContext(ctx, "/usr/local/bin/python3.12", "-I", "-S", "-B", "-c", pythonProgram)
	cmd.Dir = "/"
	cmd.Env = []string{"LD_LIBRARY_PATH=/usr/local/lib"}
	cmd.Stderr = io.Discard
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		stdin.Close()
		return err
	}
	if err = cmd.Start(); err != nil {
		cancel()
		stdin.Close()
		stdout.Close()
		return err
	}
	p.cancel, p.child, p.stdin = cancel, cmd, stdin
	p.stdout = bufio.NewReaderSize(stdout, 1<<20)
	return nil
}

func (p *pythonParser) Close() {
	if p.child == nil {
		return
	}
	p.cancel()
	p.stdin.Close()
	_ = p.child.Wait()
	p.child = nil
}

func (p *pythonParser) unavailable() error {
	p.failed = true
	p.Close()
	return errPythonParser
}

func (p *pythonParser) Parse(catalog *registry.Registry, path string, source []byte, remaining int) ([]Evidence, bool, error) {
	if p.failed {
		return nil, false, errPythonParser
	}
	if p.child == nil {
		if err := p.start(); err != nil {
			return nil, false, p.unavailable()
		}
	}
	if err := json.NewEncoder(p.stdin).Encode(pythonRequest{Source: source, Remaining: remaining}); err != nil {
		return nil, false, p.unavailable()
	}
	line, err := p.stdout.ReadSlice('\n')
	if err != nil {
		return nil, false, p.unavailable()
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	var response pythonResponse
	var trailing json.RawMessage
	if decoder.Decode(&response) != nil || decoder.Decode(&trailing) != io.EOF || len(response.Rows) > remaining {
		return nil, false, p.unavailable()
	}
	if response.Status == "syntax" && len(response.Rows) == 0 && !response.Truncated {
		return nil, false, errPythonSyntax
	}
	if response.Status == "limit" && len(response.Rows) == 0 && !response.Truncated {
		return nil, false, errPythonLimit
	}
	if response.Status != "ok" || (response.Truncated && len(response.Rows) != remaining) {
		return nil, false, p.unavailable()
	}
	results := make([]Evidence, 0, len(response.Rows))
	lastLine := 1
	for i, value := range source {
		if value == '\n' || value == '\r' && (i+1 == len(source) || source[i+1] != '\n') {
			lastLine++
		}
	}
	for _, row := range response.Rows {
		facts := catalog.Normalize(registry.Observation{Algorithm: row.Algorithm, Purpose: row.Purpose, KeySizeBits: row.KeySizeBits})
		if facts.Status == registry.Unknown && facts.Reason == "unsupported_parameter" {
			facts = catalog.Normalize(registry.Observation{Algorithm: row.Algorithm, Purpose: row.Purpose})
		}
		if facts.Status != registry.Known || row.Algorithm != facts.AlgorithmID || row.Start < 1 || row.End < row.Start || row.End > lastLine {
			return nil, false, p.unavailable()
		}
		rule := "DISC-PY-CALL-001"
		switch row.Usage {
		case "imported":
			if row.Operation != "unknown" || row.Purpose != "unknown" || row.KeySizeBits != nil {
				return nil, false, p.unavailable()
			}
			rule = "DISC-PY-IMPORT-001"
		case "observed_call":
			if !slices.Contains([]string{"digest", "hash_initialization", "mac_initialization", "key_generation", "cipher_initialization"}, row.Operation) {
				return nil, false, p.unavailable()
			}
		default:
			return nil, false, p.unavailable()
		}
		results = append(results, observationEvidence(facts, path, "python", row.Operation, row.Usage, rule, row.Start, row.End))
	}
	return results, response.Truncated, nil
}
