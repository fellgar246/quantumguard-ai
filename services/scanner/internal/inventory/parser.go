package inventory

import (
	"go/parser"
	"go/token"
	"strconv"

	"quantumguard/crypto-registry"
)

type sourceParser interface {
	Parse(catalog *registry.Registry, path string, source []byte, remaining int) (evidence []Evidence, truncated bool, err error)
}

type goImports struct{}

func (goImports) Parse(catalog *registry.Registry, path string, source []byte, remaining int) ([]Evidence, bool, error) {
	lines := token.NewFileSet()
	file, err := parser.ParseFile(lines, "source.go", source, parser.ImportsOnly|parser.SkipObjectResolution)
	if err != nil {
		return nil, false, err
	}
	var results []Evidence
	for _, item := range file.Imports {
		identifier, _ := strconv.Unquote(item.Path.Value)
		algorithm, known := catalog.LookupGoImport(identifier)
		if !known {
			continue
		}
		if len(results) == remaining {
			return results, true, nil
		}
		evidence := Evidence{
			AssetType: "algorithm", AlgorithmID: algorithm.AlgorithmID, AssetID: algorithm.AssetID,
			Operation: "unknown", Purpose: algorithm.Purpose,
			Language: "go", Path: path, LineStart: lines.PositionFor(item.Pos(), false).Line,
			LineEnd: lines.PositionFor(item.End(), false).Line, DetectionMethod: "ast", UsageLevel: "imported",
			Confidence: "high", RuleID: "DISC-GO-IMPORT-001",
		}
		results = append(results, evidence)
	}
	return results, false, nil
}
