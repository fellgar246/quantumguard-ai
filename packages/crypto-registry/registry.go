// Package registry normalizes cryptographic terminology without assessing security or observed use.
package registry

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:embed registry.v1.json
var embeddedCatalog []byte

var openDefault = sync.OnceValues(func() (*Registry, error) { return Load(embeddedCatalog) })

const (
	Known   = "known"
	Unknown = "unknown"
)

var (
	versionPattern = regexp.MustCompile(`^1\.[0-9]+\.[0-9]+$`)
	idPattern      = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	namePattern    = regexp.MustCompile(`^[A-Za-z0-9 _-]*[A-Za-z0-9][A-Za-z0-9 _-]*$`)
	importPattern  = regexp.MustCompile(`^crypto/[a-z][a-z0-9]*$`)
	families       = []string{"asymmetric", "key_agreement", "signature", "symmetric", "mac", "digest", "kem", "hybrid"}
	purposes       = []string{"key_establishment", "encryption", "signature", "hashing", "mac", "kdf", "random"}
	errMalformed   = errors.New("invalid cryptographic registry")
	errAmbiguous   = errors.New("ambiguous alias or Go import in cryptographic registry")
)

type Parameters struct {
	KeySizeBits  int    `json:"key_size_bits,omitempty"`
	ParameterSet string `json:"parameter_set,omitempty"`
}

type Observation struct {
	Algorithm    string
	KeySizeBits  *int
	ParameterSet string
	Purpose      string
}

type Result struct {
	Status      string     `json:"status"`
	Reason      string     `json:"reason,omitempty"`
	AlgorithmID string     `json:"algorithm_id"`
	Purpose     string     `json:"purpose"`
	Parameters  Parameters `json:"parameters"`
	AssetID     string     `json:"asset_id,omitempty"`
}

type alias struct {
	Name         string  `json:"name"`
	KeySizeBits  *int    `json:"key_size_bits"`
	ParameterSet *string `json:"parameter_set"`
}

type algorithm struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Family        string   `json:"family"`
	Purposes      []string `json:"purposes"`
	References    []string `json:"references"`
	Aliases       []alias  `json:"aliases"`
	KeySizes      []int    `json:"key_sizes_bits"`
	ParameterSets []string `json:"parameter_sets"`
	GoImports     []string `json:"go_imports"`
}

type catalog struct {
	Version    string      `json:"version"`
	Algorithms []algorithm `json:"algorithms"`
}

type target struct {
	algorithm  *algorithm
	parameters Parameters
}

// Registry indexes a validated, immutable version of the shared catalog.
type Registry struct {
	version string
	digest  string
	byAlias map[string]target
	imports map[string]*algorithm
}

func Default() (*Registry, error) { return openDefault() }

func (r *Registry) Version() string { return r.version }
func (r *Registry) Digest() string  { return r.digest }

func Load(data []byte) (*Registry, error) {
	if len(data) > 1<<20 {
		return nil, errMalformed
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var document catalog
	if err := decoder.Decode(&document); err != nil {
		return nil, errMalformed
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errMalformed
	}
	if !versionPattern.MatchString(document.Version) || len(document.Algorithms) == 0 || len(document.Algorithms) > 256 {
		return nil, errMalformed
	}
	result := &Registry{version: document.Version, digest: digest(data), byAlias: make(map[string]target), imports: make(map[string]*algorithm)}
	ids := make(map[string]bool)
	for index := range document.Algorithms {
		entry := &document.Algorithms[index]
		if ids[entry.ID] || !validAlgorithm(entry) {
			return nil, errMalformed
		}
		ids[entry.ID] = true
		identifiers := append([]alias{{Name: entry.ID}, {Name: entry.Name}}, entry.Aliases...)
		for _, identifier := range identifiers {
			key := lookupKey(identifier.Name)
			var parameters Parameters
			if identifier.KeySizeBits != nil {
				if *identifier.KeySizeBits < 1 {
					return nil, errMalformed
				}
				parameters.KeySizeBits = *identifier.KeySizeBits
			}
			if identifier.ParameterSet != nil {
				if *identifier.ParameterSet == "" {
					return nil, errMalformed
				}
				parameters.ParameterSet = *identifier.ParameterSet
			}
			if key == "" || key == Unknown || !namePattern.MatchString(identifier.Name) || !entry.accepts(parameters) {
				return nil, errMalformed
			}
			candidate := target{algorithm: entry, parameters: parameters}
			if current, ok := result.byAlias[key]; ok && current != candidate {
				return nil, errAmbiguous
			}
			result.byAlias[key] = candidate
		}
		for _, path := range entry.GoImports {
			if !importPattern.MatchString(path) {
				return nil, errMalformed
			}
			if _, exists := result.imports[path]; exists {
				return nil, errAmbiguous
			}
			result.imports[path] = entry
		}
	}
	return result, nil
}

func validAlgorithm(entry *algorithm) bool {
	if entry.ID == Unknown || len(entry.ID) > 64 || !idPattern.MatchString(entry.ID) || !slices.Contains(families, entry.Family) || len(entry.Purposes) == 0 || len(entry.References) == 0 {
		return false
	}
	if hasDuplicates(entry.Purposes) || hasDuplicates(entry.KeySizes) || hasDuplicates(entry.ParameterSets) || hasDuplicates(entry.References) {
		return false
	}
	for _, purpose := range entry.Purposes {
		if !slices.Contains(purposes, purpose) {
			return false
		}
	}
	for _, size := range entry.KeySizes {
		if size < 1 || size > 16384 {
			return false
		}
	}
	parameterKeys := make(map[string]bool, len(entry.ParameterSets))
	for _, parameter := range entry.ParameterSets {
		key := lookupKey(parameter)
		if len(parameter) > 64 || !idPattern.MatchString(parameter) || parameterKeys[key] {
			return false
		}
		parameterKeys[key] = true
	}
	for _, source := range entry.References {
		link, err := url.Parse(source)
		if err != nil || link.Scheme != "https" || link.Hostname() == "" || link.User != nil {
			return false
		}
	}
	return true
}

func hasDuplicates[Item comparable](items []Item) bool {
	seen := make(map[Item]bool, len(items))
	for _, item := range items {
		if seen[item] {
			return true
		}
		seen[item] = true
	}
	return false
}

func (a *algorithm) accepts(p Parameters) bool {
	return (p.KeySizeBits == 0 || slices.Contains(a.KeySizes, p.KeySizeBits)) &&
		(p.ParameterSet == "" || slices.Contains(a.ParameterSets, p.ParameterSet))
}

func (a *algorithm) matchParameterSet(input string) string {
	key := lookupKey(input)
	for _, parameter := range a.ParameterSets {
		if lookupKey(parameter) == key {
			return parameter
		}
	}
	return ""
}

func (r *Registry) Normalize(input Observation) Result {
	resolved, ok := r.byAlias[lookupKey(input.Algorithm)]
	if !ok {
		return unresolved(Unknown, "unknown_algorithm")
	}
	entry, p := resolved.algorithm, resolved.parameters
	if input.KeySizeBits != nil {
		if p.KeySizeBits != 0 && p.KeySizeBits != *input.KeySizeBits {
			return unresolved(entry.ID, "parameter_conflict")
		}
		if *input.KeySizeBits < 1 {
			return unresolved(entry.ID, "unsupported_parameter")
		}
		p.KeySizeBits = *input.KeySizeBits
	}
	if input.ParameterSet != "" {
		parameter := entry.matchParameterSet(input.ParameterSet)
		if parameter == "" {
			return unresolved(entry.ID, "unsupported_parameter")
		}
		if p.ParameterSet != "" && p.ParameterSet != parameter {
			return unresolved(entry.ID, "parameter_conflict")
		}
		p.ParameterSet = parameter
	}
	if !entry.accepts(p) {
		return unresolved(entry.ID, "unsupported_parameter")
	}
	purpose := input.Purpose
	if purpose == "" {
		purpose = Unknown
	}
	if purpose != Unknown && !slices.Contains(entry.Purposes, purpose) {
		return unresolved(entry.ID, "unsupported_purpose")
	}
	return identified(entry.ID, purpose, p)
}

func (r *Registry) LookupGoImport(path string) (Result, bool) {
	entry, ok := r.imports[path]
	if !ok {
		return Result{}, false
	}
	return identified(entry.ID, Unknown, Parameters{}), true
}

func identified(algorithmID, purpose string, p Parameters) Result {
	identity := struct {
		Kind        string     `json:"kind"`
		AlgorithmID string     `json:"algorithm_id"`
		Parameters  Parameters `json:"parameters"`
		Purpose     string     `json:"purpose"`
	}{"quantumguard-asset-v1", algorithmID, p, purpose}
	// This fixed structure has only string and integer fields.
	data, _ := json.Marshal(identity)
	return Result{Status: Known, AlgorithmID: algorithmID, Purpose: purpose, Parameters: p, AssetID: digest(data)}
}

func unresolved(algorithmID, reason string) Result {
	return Result{Status: Unknown, Reason: reason, AlgorithmID: algorithmID, Purpose: Unknown}
}

func lookupKey(value string) string {
	if len(value) > 96 {
		return ""
	}
	var key strings.Builder
	for _, char := range strings.TrimSpace(value) {
		switch {
		case char >= 'A' && char <= 'Z':
			key.WriteRune(char + ('a' - 'A'))
		case char >= 'a' && char <= 'z' || char >= '0' && char <= '9':
			key.WriteRune(char)
		case char == '-' || char == '_' || char == ' ':
		default:
			return ""
		}
	}
	return key.String()
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
