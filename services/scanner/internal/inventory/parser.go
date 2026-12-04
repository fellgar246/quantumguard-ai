package inventory

import (
	"go/parser"
	"go/token"
	"strconv"
)

type sourceParser interface {
	Parse(path string, source []byte, remaining int) (evidence []Evidence, truncated bool, err error)
}

type goImports struct{}

var goAlgorithms = map[string]string{
	"crypto/aes": "aes", "crypto/des": "des", "crypto/dsa": "dsa",
	"crypto/ecdh": "ecdh", "crypto/ecdsa": "ecdsa", "crypto/ed25519": "ed25519",
	"crypto/hmac": "hmac", "crypto/md5": "md5", "crypto/rsa": "rsa",
	"crypto/sha1": "sha1", "crypto/sha256": "sha-256", "crypto/sha512": "sha-512",
}

func (goImports) Parse(path string, source []byte, remaining int) ([]Evidence, bool, error) {
	lines := token.NewFileSet()
	file, err := parser.ParseFile(lines, "source.go", source, parser.ImportsOnly|parser.SkipObjectResolution)
	if err != nil {
		return nil, false, err
	}
	var results []Evidence
	for _, item := range file.Imports {
		identifier, _ := strconv.Unquote(item.Path.Value)
		algorithm, known := goAlgorithms[identifier]
		if !known {
			continue
		}
		if len(results) == remaining {
			return results, true, nil
		}
		evidence := Evidence{
			AssetType: "algorithm", AlgorithmID: algorithm, Operation: "unknown", Purpose: "unknown",
			Language: "go", Path: path, LineStart: lines.PositionFor(item.Pos(), false).Line,
			LineEnd: lines.PositionFor(item.End(), false).Line, DetectionMethod: "ast", UsageLevel: "imported",
			Confidence: "high", RuleID: "DISC-GO-IMPORT-001",
		}
		evidence.EvidenceHash = normalizedHash(evidence)
		results = append(results, evidence)
	}
	return results, false, nil
}
