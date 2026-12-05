package inventory

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"io"
	"os/exec"
	"runtime"
	"slices"

	"quantumguard/crypto-registry"
)

const pythonVersion = "3.12.16"
const nodeVersion = "24.23.0"
const typeScriptVersion = "5.9.3"

//go:embed python_ast.py
var pythonProgram string

//go:embed node_ast.cjs
var nodeProgram string

func newPythonParser(ctx context.Context) *parserProcess {
	return &parserProcess{
		ctx: ctx, program: "/usr/local/bin/python3.12",
		args: []string{"-I", "-S", "-B", "-c", pythonProgram},
		env:  []string{"LD_LIBRARY_PATH=/usr/local/lib"},
	}
}

func newNodeParser(ctx context.Context) *parserProcess {
	args := []string{"--permission", "--allow-fs-read=/opt/quantumguard/typescript.js"}
	if runtime.GOARCH == "amd64" {
		// Rosetta uses this pseudo-file while Node opens the bundled compiler.
		args = append(args, "--allow-fs-read=/proc/.reset")
	}
	args = append(args, "--jitless", "--max-old-space-size=56", "--max-semi-space-size=2",
		"--disable-proto=throw", "--eval", nodeProgram)
	return &parserProcess{
		ctx: ctx, program: "/usr/local/bin/node", env: []string{},
		args: args,
	}
}

type parserProcess struct {
	ctx     context.Context
	program string
	args    []string
	env     []string
	cancel  context.CancelFunc
	child   *exec.Cmd
	stdin   io.WriteCloser
	stdout  *bufio.Reader
	failed  bool
}

type parserRequest struct {
	Format    string `json:"format"`
	Source    []byte `json:"source"`
	Remaining int    `json:"remaining"`
}

type parserObservation struct {
	Algorithm   string `json:"algorithm"`
	Purpose     string `json:"purpose"`
	Operation   string `json:"operation"`
	Usage       string `json:"usage"`
	KeySizeBits *int   `json:"key_size_bits"`
	Start       int    `json:"start"`
	End         int    `json:"end"`
	Library     string `json:"library,omitempty"`
}

type parserResponse struct {
	Status    string              `json:"status"`
	Rows      []parserObservation `json:"rows"`
	Truncated bool                `json:"truncated"`
	Limited   bool                `json:"limited"`
}

func (p *parserProcess) start() error {
	ctx, cancel := context.WithCancel(p.ctx)
	// The executable, arguments and program are fixed. Only data is sent on stdin.
	cmd := exec.CommandContext(ctx, p.program, p.args...)
	cmd.Dir, cmd.Env, cmd.Stderr = "/", p.env, io.Discard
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

func (p *parserProcess) Close() {
	if p.child == nil {
		return
	}
	p.cancel()
	p.stdin.Close()
	_ = p.child.Wait()
	p.child = nil
}

func (p *parserProcess) unavailable() error {
	p.failed = true
	p.Close()
	return errParserUnavailable
}

func (p *parserProcess) request(format string, source []byte, remaining int) (parserResponse, error) {
	var response parserResponse
	if p.failed {
		return response, errParserUnavailable
	}
	if p.child == nil {
		if err := p.start(); err != nil {
			return response, p.unavailable()
		}
	}
	if err := json.NewEncoder(p.stdin).Encode(parserRequest{Format: format, Source: source, Remaining: remaining}); err != nil {
		return response, p.unavailable()
	}
	line, err := p.stdout.ReadSlice('\n')
	if err != nil {
		return response, p.unavailable()
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	var trailing json.RawMessage
	if decoder.Decode(&response) != nil || decoder.Decode(&trailing) != io.EOF || len(response.Rows) > remaining {
		return response, p.unavailable()
	}
	if len(response.Rows) == 0 && !response.Truncated && !response.Limited {
		switch response.Status {
		case "syntax":
			return response, errSyntax
		case "limit":
			return response, errParserLimit
		}
	}
	if response.Status != "ok" || (response.Truncated && len(response.Rows) != remaining) {
		return response, p.unavailable()
	}
	return response, nil
}

func parseWorker(p *parserProcess, catalog *registry.Registry, path, format string, source []byte, remaining int) ([]Evidence, bool, error) {
	response, err := p.request(format, source, remaining)
	if err != nil {
		return nil, false, err
	}
	result := records{remaining: remaining, truncated: response.Truncated, limited: response.Limited}
	lastLine := 1 + bytes.Count(source, []byte{'\n'})
	for i, value := range source {
		if value == '\r' && (i+1 == len(source) || source[i+1] != '\n') {
			lastLine++
		}
	}
	language, rulePrefix := "python", "DISC-PY"
	if format != "py" && format != "pyproj" {
		language, rulePrefix = "javascript", "DISC-JS"
		if slices.Contains([]string{"ts", "cts", "mts", "tsx"}, format) {
			language = "typescript"
		}
		lastLine += bytes.Count(source, []byte("\u2028")) + bytes.Count(source, []byte("\u2029"))
	}
	for _, row := range response.Rows {
		if row.Start < 1 || row.End < row.Start || row.End > lastLine {
			return nil, false, p.unavailable()
		}
		if format == "pyproj" {
			if !pythonLibraries[row.Library] || row.Start != 1 || row.End != 1 || row.Algorithm != "" ||
				row.Purpose != "" || row.Operation != "" || row.Usage != "" || row.KeySizeBits != nil {
				return nil, false, p.unavailable()
			}
			result.add(libraryEvidence("pypi", row.Library, language, path, "DISC-PY-PROJECT-001", "manifest", 1))
			continue
		}
		facts := catalog.Normalize(registry.Observation{Algorithm: row.Algorithm, Purpose: row.Purpose, KeySizeBits: row.KeySizeBits})
		if facts.Status == registry.Unknown && facts.Reason == "unsupported_parameter" {
			facts = catalog.Normalize(registry.Observation{Algorithm: row.Algorithm, Purpose: row.Purpose})
		}
		if facts.Status != registry.Known || row.Algorithm != facts.AlgorithmID || row.Library != "" {
			return nil, false, p.unavailable()
		}
		var rule string
		switch row.Usage {
		case "imported":
			if row.Operation != "unknown" || row.Purpose != "unknown" || row.KeySizeBits != nil {
				return nil, false, p.unavailable()
			}
			rule = rulePrefix + "-IMPORT-001"
		case "observed_call":
			if !slices.Contains([]string{"digest", "hash_initialization", "mac_initialization", "key_generation",
				"cipher_initialization", "encrypt", "decrypt", "sign", "verify"}, row.Operation) {
				return nil, false, p.unavailable()
			}
			rule = rulePrefix + "-CALL-001"
		default:
			return nil, false, p.unavailable()
		}
		result.add(observationEvidence(facts, path, language, row.Operation, row.Usage, rule, row.Start, row.End))
	}
	return result.result()
}
