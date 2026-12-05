//go:build linux || darwin

package inventory

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"quantumguard/crypto-registry"
)

const MaxTimeout = 120 * time.Second

type limits struct {
	Entries    int   `json:"entries"`
	Depth      int   `json:"depth"`
	FileBytes  int64 `json:"file_bytes"`
	TotalBytes int64 `json:"total_bytes"`
	Evidence   int   `json:"evidence"`
	TimeoutNS  int64 `json:"timeout_ns"`
}

var defaultLimits = limits{Entries: 4096, Depth: 32, FileBytes: 1 << 20, TotalBytes: 20 << 20, Evidence: 4096}

var (
	ErrInvalidRoot = errors.New("scan input must be a readable local directory")
	ErrNoResult    = errors.New("scan ended before any usable input could be analyzed")
)

type manifestEntry struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

type scanner struct {
	ctx      context.Context
	limits   limits
	parser   sourceParser
	catalog  *registry.Registry
	device   uint64
	entries  int
	stopped  bool
	manifest []manifestEntry
	warnings map[string]int
	report   Report
}

func Scan(ctx context.Context, path string, timeout time.Duration) (Report, error) {
	configured := defaultLimits
	configured.TimeoutNS = timeout.Nanoseconds()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	python := newPythonParser(ctx)
	node := newNodeParser(ctx)
	defer python.Close()
	defer node.Close()
	return collect(ctx, path, configured, mixedParser{python: python, node: node})
}

func collect(ctx context.Context, path string, configured limits, parser sourceParser) (Report, error) {
	catalog, err := registry.Default()
	if err != nil {
		return Report{}, err
	}
	started := time.Now()
	info, err := os.Lstat(filepath.Clean(path))
	if err != nil || !info.IsDir() {
		return Report{}, ErrInvalidRoot
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return Report{}, ErrInvalidRoot
	}
	defer root.Close()
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		return Report{}, ErrInvalidRoot
	}
	stat, ok := actual.Sys().(*syscall.Stat_t)
	if !ok {
		return Report{}, ErrInvalidRoot
	}
	state := scanner{
		ctx: ctx, limits: configured, parser: parser, catalog: catalog, device: uint64(stat.Dev),
		warnings: make(map[string]int), manifest: make([]manifestEntry, 0),
		report: Report{SchemaVersion: SchemaVersion, ScannerVersion: ScannerVersion,
			RegistryVersion: catalog.Version(), RegistryDigest: catalog.Digest(),
			ConfigHash: normalizedHash(struct {
				Limits         limits `json:"limits"`
				RegistryDigest string `json:"registry_digest"`
				PythonParser   string `json:"python_parser"`
				NodeParser     string `json:"node_parser"`
				TypeScript     string `json:"typescript"`
			}{configured, catalog.Digest(), pythonVersion, nodeVersion, typeScriptVersion}), StartedAt: started.UTC(), Status: "completed",
			Coverage: Coverage{TraversalComplete: true}, Evidence: []Evidence{}, Warnings: []Warning{},
			LanguageCoverage: initialCoverage()},
	}
	state.walk(root, "", 0)
	if !state.report.Coverage.TraversalComplete && state.report.Coverage.FilesAnalyzed == 0 {
		return state.report, ErrNoResult
	}
	state.report.SnapshotID = normalizedHash(state.manifest)
	for index := range state.report.Evidence {
		record := &state.report.Evidence[index]
		record.EvidenceHash = normalizedHash(struct {
			SnapshotID string   `json:"snapshot_id"`
			Evidence   Evidence `json:"evidence"`
		}{state.report.SnapshotID, *record})
	}
	state.report.DurationMS = time.Since(started).Milliseconds()
	for code, count := range state.warnings {
		state.report.Warnings = append(state.report.Warnings, Warning{Code: code, Count: count})
	}
	sort.Slice(state.report.Warnings, func(i, j int) bool { return state.report.Warnings[i].Code < state.report.Warnings[j].Code })
	return state.report, nil
}

func (s *scanner) warn(code string) { s.warnings[code]++ }

func (s *scanner) incomplete(code string) {
	s.warn(code)
	s.report.Status = "partial"
	s.report.Coverage.TraversalComplete = false
}

func (s *scanner) stop(code string) {
	if !s.stopped {
		s.incomplete(code)
		s.stopped = true
	}
}

func (s *scanner) shouldStop() bool {
	if s.ctx.Err() != nil {
		s.stop("deadline")
	}
	return s.stopped
}

func (s *scanner) walk(root *os.Root, relative string, depth int) {
	if s.shouldStop() {
		return
	}
	folder, err := root.Open(".")
	if err != nil {
		s.incomplete("directory_unavailable")
		return
	}
	remaining := s.limits.Entries - s.entries
	entries, err := folder.ReadDir(remaining + 1)
	folder.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		s.incomplete("directory_unavailable")
		return
	}
	if len(entries) > remaining {
		s.stop("entry_limit")
		return
	}
	s.entries += len(entries)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if s.shouldStop() {
			return
		}
		name := entry.Name()
		info, err := root.Lstat(name)
		if err != nil {
			s.incomplete("entry_unavailable")
			continue
		}
		path := filepath.Join(relative, name)
		if info.IsDir() {
			if excludedDirectory(name) {
				s.warn("directory_excluded")
				continue
			}
			if depth >= s.limits.Depth {
				s.incomplete("depth_limit")
				continue
			}
			s.walkChild(root, name, path, info, depth+1)
			continue
		}
		s.report.Coverage.FilesEligible++
		format := formatFor(name)
		language := s.languageFor(format.coverage)
		language.FilesEligible++
		analyzed := s.report.Coverage.FilesAnalyzed
		s.scanFile(root, name, path, info, format, language)
		if analyzed != s.report.Coverage.FilesAnalyzed {
			language.FilesAnalyzed++
		} else {
			language.FilesSkipped++
		}
	}
}

func excludedDirectory(name string) bool {
	return strings.HasPrefix(name, ".") || name == "vendor" || name == "node_modules"
}

func (s *scanner) sameDevice(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && s.device == uint64(stat.Dev)
}

func (s *scanner) walkChild(root *os.Root, name, path string, expected os.FileInfo, depth int) {
	if !s.sameDevice(expected) {
		s.warn("mount_skipped")
		return
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		s.incomplete("directory_unavailable")
		return
	}
	defer child.Close()
	actual, err := child.Stat(".")
	if err != nil || !os.SameFile(expected, actual) {
		s.incomplete("directory_changed")
		return
	}
	s.walk(child, path, depth)
}

func (s *scanner) skip(code string) {
	s.report.Coverage.FilesSkipped++
	s.warn(code)
}

func (s *scanner) languageFor(name string) *LanguageCoverage {
	for index := range s.report.LanguageCoverage {
		if s.report.LanguageCoverage[index].Language == name {
			return &s.report.LanguageCoverage[index]
		}
	}
	panic("unregistered scanner format")
}

func (s *scanner) scanFile(root *os.Root, name, relative string, info os.FileInfo, format sourceFormat, language *LanguageCoverage) {
	switch {
	case !info.Mode().IsRegular() || !s.sameDevice(info) || info.Sys().(*syscall.Stat_t).Nlink != 1:
		s.skip("unsafe_file")
	case strings.HasPrefix(name, ".") || language.Language == "other":
		language.UnsupportedFiles++
		s.skip("unsupported_file")
	case info.Size() > s.limits.FileBytes:
		s.skip("file_size_limit")
	case info.Size() > s.limits.TotalBytes-s.report.Coverage.BytesRead:
		s.report.Coverage.FilesSkipped++
		s.stop("input_size_limit")
	default:
		s.readSource(root, name, relative, info, format, language)
	}
}

func (s *scanner) readSource(root *os.Root, name, relative string, expected os.FileInfo, format sourceFormat, language *LanguageCoverage) {
	file, err := openSource(root, name)
	if err != nil {
		s.report.Coverage.FilesSkipped++
		s.incomplete("file_unavailable")
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(info, expected) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		s.report.Coverage.FilesSkipped++
		s.incomplete("file_changed")
		return
	}
	limit := min(s.limits.FileBytes, s.limits.TotalBytes-s.report.Coverage.BytesRead)
	if info.Size() > limit || info.Size() != expected.Size() {
		s.report.Coverage.FilesSkipped++
		s.incomplete("file_changed")
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, info.Size()))
	s.report.Coverage.BytesRead += int64(len(data))
	after, statErr := file.Stat()
	if err != nil || statErr != nil || int64(len(data)) != info.Size() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		s.report.Coverage.FilesSkipped++
		s.incomplete("file_changed")
		return
	}
	if s.shouldStop() {
		s.report.Coverage.FilesSkipped++
		return
	}
	pathID := strings.TrimPrefix(fingerprint([]byte(filepath.ToSlash(relative))), "sha256:")
	s.manifest = append(s.manifest, manifestEntry{Path: pathID, Content: fingerprint(data)})
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		s.skip("binary_file")
		return
	}
	results, truncated, err := s.parser.Parse(s.catalog, "source/"+pathID+"."+format.suffix, data, s.limits.Evidence-len(s.report.Evidence))
	if errors.Is(err, errLimited) {
		language.LimitedFiles++
		s.incomplete("unsupported_construct")
	} else if err != nil {
		s.report.Coverage.FilesSkipped++
		if s.shouldStop() {
			return
		}
		if errors.Is(err, errParserUnavailable) {
			language.ParserFailures++
			s.incomplete("parser_unavailable")
		} else if errors.Is(err, errParserLimit) {
			language.ParserFailures++
			s.incomplete("parser_resource_limit")
		} else {
			language.ParseErrors++
			s.incomplete("parse_error")
		}
		return
	}
	s.report.Coverage.FilesAnalyzed++
	s.report.Evidence = append(s.report.Evidence, results...)
	if truncated {
		s.stop("evidence_limit")
	}
	s.shouldStop()
}
