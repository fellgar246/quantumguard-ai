package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

const (
	SchemaVersion  = "1.3"
	ScannerVersion = "0.4.0"
)

type Coverage struct {
	FilesEligible     int   `json:"files_eligible"`
	FilesAnalyzed     int   `json:"files_analyzed"`
	FilesSkipped      int   `json:"files_skipped"`
	BytesRead         int64 `json:"bytes_read"`
	TraversalComplete bool  `json:"traversal_complete"`
}

type Warning struct {
	Code  string `json:"code"`
	Count int    `json:"count"`
}

type LanguageCoverage struct {
	Language         string `json:"language"`
	FilesEligible    int    `json:"files_eligible"`
	FilesAnalyzed    int    `json:"files_analyzed"`
	FilesSkipped     int    `json:"files_skipped"`
	ParseErrors      int    `json:"parse_errors"`
	ParserFailures   int    `json:"parser_failures"`
	UnsupportedFiles int    `json:"unsupported_files"`
	LimitedFiles     int    `json:"limited_files"`
}

type Evidence struct {
	AssetType       string               `json:"asset_type"`
	AlgorithmID     string               `json:"algorithm_id,omitempty"`
	AssetID         string               `json:"asset_id"`
	ParameterSet    string               `json:"parameter_set,omitempty"`
	KeySizeBits     *int                 `json:"key_size_bits"`
	Operation       string               `json:"operation"`
	Purpose         string               `json:"purpose"`
	Language        string               `json:"language"`
	Path            string               `json:"path"`
	LineStart       int                  `json:"line_start"`
	LineEnd         int                  `json:"line_end"`
	DetectionMethod string               `json:"detection_method"`
	UsageLevel      string               `json:"usage_level"`
	Confidence      string               `json:"confidence"`
	RuleID          string               `json:"rule_id"`
	EvidenceHash    string               `json:"evidence_hash,omitempty"`
	LibraryID       string               `json:"library_id,omitempty"`
	Protocol        string               `json:"protocol,omitempty"`
	Certificate     *CertificateMetadata `json:"certificate,omitempty"`
}

type CertificateMetadata struct {
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	IsCA               bool      `json:"is_ca"`
}

type Report struct {
	SchemaVersion    string             `json:"schema_version"`
	ScannerVersion   string             `json:"scanner_version"`
	RegistryVersion  string             `json:"registry_version"`
	RegistryDigest   string             `json:"registry_digest"`
	SnapshotID       string             `json:"snapshot_id"`
	ConfigHash       string             `json:"config_hash"`
	StartedAt        time.Time          `json:"started_at"`
	DurationMS       int64              `json:"duration_ms"`
	Status           string             `json:"status"`
	Coverage         Coverage           `json:"coverage"`
	LanguageCoverage []LanguageCoverage `json:"language_coverage"`
	Evidence         []Evidence         `json:"evidence"`
	Warnings         []Warning          `json:"warnings"`
}

func fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func normalizedHash(value any) string {
	// Only scanner-owned structures with fixed fields are serialized here.
	encoded, err := json.Marshal(value)
	if err != nil {
		panic("invalid scanner fingerprint input")
	}
	return fingerprint(encoded)
}
