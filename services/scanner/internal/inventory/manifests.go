package inventory

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var npmLibraries = map[string]bool{
	"@noble/curves": true, "@noble/hashes": true, "@noble/post-quantum": true,
	"bcrypt": true, "crypto-js": true, "jose": true, "libsodium-wrappers": true,
	"node-forge": true, "tweetnacl": true,
}
var goLibraries = map[string]bool{
	"golang.org/x/crypto": true, "github.com/cloudflare/circl": true,
	"github.com/ProtonMail/go-crypto": true, "filippo.io/edwards25519": true,
}
var pythonLibraries = map[string]bool{
	"bcrypt": true, "cryptography": true, "pycryptodome": true, "pycryptodomex": true,
	"pynacl": true, "pyopenssl": true,
}

func libraryEvidence(ecosystem, name, language, path, rule, method string, line int) Evidence {
	id := ecosystem + ":" + strings.ToLower(name)
	return Evidence{
		AssetType: "library", LibraryID: id, AssetID: normalizedHash([]string{"library", id}),
		Operation: "unknown", Purpose: "unknown", Language: language, Path: path,
		LineStart: line, LineEnd: line, DetectionMethod: method,
		UsageLevel: "declared_dependency", Confidence: "high", RuleID: rule,
	}
}

func jsonObject(data []byte) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(data))
	var trailing json.RawMessage
	if decoder.Decode(&object) != nil || object == nil || decoder.Decode(&trailing) != io.EOF {
		return nil, errSyntax
	}
	return object, nil
}

func parseNPM(path string, data []byte, remaining int, lock bool) ([]Evidence, bool, error) {
	object, err := jsonObject(data)
	if err != nil {
		return nil, false, err
	}
	rule, method := "DISC-NPM-MANIFEST-001", "manifest"
	if lock {
		var version int
		if json.Unmarshal(object["lockfileVersion"], &version) != nil || version < 1 {
			return nil, false, errSyntax
		}
		if version != 2 && version != 3 {
			return nil, false, errLimited
		}
		packages, err := jsonObject(object["packages"])
		if err != nil {
			return nil, false, err
		}
		object, err = jsonObject(packages[""])
		if err != nil {
			return nil, false, err
		}
		rule, method = "DISC-NPM-LOCK-001", "lockfile"
	}
	result := records{remaining: remaining}
	seen := make(map[string]bool)
	for _, section := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		if object[section] == nil {
			continue
		}
		dependencies, err := jsonObject(object[section])
		if err != nil {
			return nil, false, err
		}
		for name, raw := range dependencies {
			var specifier *string
			if json.Unmarshal(raw, &specifier) != nil || specifier == nil || strings.TrimSpace(*specifier) == "" {
				return nil, false, errSyntax
			}
			if !npmLibraries[name] {
				continue
			}
			if !registrySpecifier.MatchString(strings.TrimSpace(*specifier)) {
				result.limited = true
				continue
			}
			seen[name] = true
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		result.add(libraryEvidence("npm", name, "javascript", path, rule, method, 1))
	}
	return result.result()
}

var registrySpecifier = regexp.MustCompile(`^[a-zA-Z0-9.*^~<>=| -]+$`)
var moduleVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

func parseGoModule(path string, data []byte, remaining int) ([]Evidence, bool, error) {
	result := records{remaining: remaining}
	inBlock, module := "", false
	for index, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "//")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		directive := inBlock
		if directive == "" {
			directive, fields = fields[0], fields[1:]
			switch directive {
			case "module":
				if module || len(fields) != 1 {
					return nil, false, errSyntax
				}
				module = true
				continue
			case "go", "toolchain":
				if len(fields) != 1 {
					return nil, false, errSyntax
				}
				continue
			case "require", "exclude", "replace", "retract", "tool", "ignore", "godebug":
				if len(fields) == 1 && fields[0] == "(" {
					inBlock = directive
					continue
				}
			default:
				result.limited = true
				continue
			}
		} else if len(fields) == 1 && fields[0] == ")" {
			inBlock = ""
			continue
		}
		if directive != "require" {
			if len(fields) == 0 {
				return nil, false, errSyntax
			}
			continue
		}
		if len(fields) != 2 || !moduleVersion.MatchString(fields[1]) {
			return nil, false, errSyntax
		}
		name := fields[0]
		if strings.HasPrefix(name, "\"") || strings.HasPrefix(name, "`") {
			value, err := strconv.Unquote(name)
			if err != nil {
				return nil, false, errSyntax
			}
			name = value
		}
		if goLibraries[name] {
			result.add(libraryEvidence("go", name, "go", path, "DISC-GO-MODULE-001", "manifest", index+1))
		}
	}
	if !module || inBlock != "" {
		return nil, false, errSyntax
	}
	return result.result()
}

var requirementName = regexp.MustCompile(`^([a-zA-Z0-9]+(?:[-_.]+[a-zA-Z0-9]+)*)\s*(?:\[[a-zA-Z0-9_, .-]+\])?\s*(.*)$`)
var requirementVersion = regexp.MustCompile(`^(?:===|==|!=|~=|<=|>=|<|>)\s*[0-9A-Za-z.*+!_-]+(?:\s*,\s*(?:===|==|!=|~=|<=|>=|<|>)\s*[0-9A-Za-z.*+!_-]+)*$`)
var pythonSeparators = regexp.MustCompile(`[-_.]+`)

func parseRequirements(path string, data []byte, remaining int) ([]Evidence, bool, error) {
	result := records{remaining: remaining}
	continued := false
	for index, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if continued || strings.HasSuffix(line, "\\") {
			result.limited = true
			continued = strings.HasSuffix(line, "\\")
			continue
		}
		match := requirementName.FindStringSubmatch(line)
		if match == nil {
			result.limited = true
			continue
		}
		specifier, marker, conditional := strings.Cut(match[2], ";")
		specifier = strings.TrimSpace(specifier)
		if (conditional && strings.TrimSpace(marker) == "") ||
			(specifier != "" && !requirementVersion.MatchString(specifier)) {
			result.limited = true
			continue
		}
		name := pythonSeparators.ReplaceAllString(strings.ToLower(match[1]), "-")
		if pythonLibraries[name] {
			result.add(libraryEvidence("pypi", name, "python", path, "DISC-PY-REQUIREMENT-001", "manifest", index+1))
		}
	}
	return result.result()
}
