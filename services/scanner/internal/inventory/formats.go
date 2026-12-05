package inventory

import (
	"errors"
	"path/filepath"
	"strings"

	"quantumguard/crypto-registry"
)

var (
	errParserUnavailable = errors.New("parser is unavailable")
	errParserLimit       = errors.New("parser resource limit")
	errSyntax            = errors.New("input syntax could not be parsed")
	errLimited           = errors.New("input contains unsupported constructs")
)

type sourceFormat struct {
	suffix   string
	coverage string
}

var namedFormats = map[string]sourceFormat{
	"package.json":        {"npm", "npm_manifest"},
	"package-lock.json":   {"npmlock", "npm_lock"},
	"npm-shrinkwrap.json": {"npmlock", "npm_lock"},
	"go.mod":              {"gomod", "go_module"},
	"pyproject.toml":      {"pyproj", "python_project"},
	"requirements.txt":    {"req", "requirements"},
}

var extensionFormats = map[string]sourceFormat{
	".go": {"go", "go"}, ".py": {"py", "python"},
	".js": {"js", "javascript"}, ".cjs": {"cjs", "javascript"}, ".mjs": {"mjs", "javascript"}, ".jsx": {"jsx", "javascript"},
	".ts": {"ts", "typescript"}, ".cts": {"cts", "typescript"}, ".mts": {"mts", "typescript"}, ".tsx": {"tsx", "typescript"},
	".tf": {"tf", "terraform"}, ".conf": {"nginx", "nginx"},
	".pem": {"cert", "certificate"}, ".crt": {"cert", "certificate"}, ".cer": {"cert", "certificate"},
}

func formatFor(name string) sourceFormat {
	if format, found := namedFormats[name]; found {
		return format
	}
	if format, found := extensionFormats[filepath.Ext(name)]; found {
		return format
	}
	return sourceFormat{coverage: "other"}
}

func initialCoverage() []LanguageCoverage {
	names := []string{"go", "python", "javascript", "typescript", "npm_manifest", "npm_lock", "go_module",
		"python_project", "requirements", "terraform", "nginx", "certificate", "other"}
	coverage := make([]LanguageCoverage, len(names))
	for index, name := range names {
		coverage[index].Language = name
	}
	return coverage
}

type mixedParser struct {
	python *parserProcess
	node   *parserProcess
}

func (p mixedParser) Parse(catalog *registry.Registry, path string, source []byte, remaining int) ([]Evidence, bool, error) {
	suffix := strings.TrimPrefix(filepath.Ext(path), ".")
	switch suffix {
	case "go":
		return (goImports{}).Parse(catalog, path, source, remaining)
	case "py", "pyproj":
		return parseWorker(p.python, catalog, path, suffix, source, remaining)
	case "js", "cjs", "mjs", "jsx", "ts", "cts", "mts", "tsx":
		return parseWorker(p.node, catalog, path, suffix, source, remaining)
	case "npm", "npmlock":
		return parseNPM(path, source, remaining, suffix == "npmlock")
	case "gomod":
		return parseGoModule(path, source, remaining)
	case "req":
		return parseRequirements(path, source, remaining)
	case "tf":
		return parseTerraform(catalog, path, source, remaining)
	case "nginx":
		return parseNginx(path, source, remaining)
	case "cert":
		return parseCertificate(path, source, remaining)
	}
	return nil, false, errLimited
}

type records struct {
	evidence  []Evidence
	remaining int
	truncated bool
	limited   bool
}

func (r *records) add(result Evidence) {
	if len(r.evidence) == r.remaining {
		r.truncated = true
		return
	}
	r.evidence = append(r.evidence, result)
}

func (r records) result() ([]Evidence, bool, error) {
	if r.limited {
		return r.evidence, r.truncated, errLimited
	}
	return r.evidence, r.truncated, nil
}
