package inventory

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"

	"quantumguard/crypto-registry"
)

type sourceParser interface {
	Parse(catalog *registry.Registry, path string, source []byte, remaining int) (evidence []Evidence, truncated bool, err error)
}

type goImports struct{}

func (goImports) Parse(catalog *registry.Registry, path string, source []byte, remaining int) ([]Evidence, bool, error) {
	lines := token.NewFileSet()
	// The standard parser resolves local bindings without loading dependency code.
	file, err := parser.ParseFile(lines, "source.go", source, parser.AllErrors)
	if err != nil {
		return nil, false, err
	}
	var results []Evidence
	imports := make(map[string]string)
	for _, item := range file.Imports {
		identifier, _ := strconv.Unquote(item.Path.Value)
		algorithm, known := catalog.LookupGoImport(identifier)
		name := identifier[strings.LastIndexByte(identifier, '/')+1:]
		if item.Name != nil {
			name = item.Name.Name
		}
		if name != "." && name != "_" {
			if _, seen := imports[name]; seen {
				imports[name] = ""
			} else {
				imports[name] = algorithm.AlgorithmID
			}
		}
		if !known {
			continue
		}
		if len(results) == remaining {
			return results, true, nil
		}
		results = append(results, observationEvidence(algorithm, path, "go", "unknown", "imported", "DISC-GO-IMPORT-001",
			lines.PositionFor(item.Pos(), false).Line, lines.PositionFor(item.End(), false).Line))
	}
	truncated := false
	for node := range ast.Preorder(file) {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			continue
		}
		selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok {
			continue
		}
		pkg, ok := ast.Unparen(selector.X).(*ast.Ident)
		if !ok || pkg.Obj != nil {
			continue
		}
		rule, ok := goCallRules[imports[pkg.Name]+"."+selector.Sel.Name]
		if !ok {
			continue
		}
		if len(results) >= remaining {
			truncated = true
			break
		}
		bits := goKeySize(rule.parameter, call.Args)
		facts := catalog.Normalize(registry.Observation{Algorithm: imports[pkg.Name], Purpose: rule.purpose, KeySizeBits: bits})
		if facts.Status != registry.Known {
			facts = catalog.Normalize(registry.Observation{Algorithm: imports[pkg.Name], Purpose: rule.purpose})
		}
		results = append(results, observationEvidence(facts, path, "go", rule.operation, "observed_call", "DISC-GO-CALL-001",
			lines.PositionFor(call.Pos(), false).Line, lines.PositionFor(call.End(), false).Line))
	}
	return results, truncated, nil
}

type callRule struct {
	purpose   string
	operation string
	parameter string
}

var goCallRules = map[string]callRule{
	"rsa.GenerateKey":    {purpose: "unknown", operation: "key_generation", parameter: "rsa_bits"},
	"rsa.SignPSS":        {purpose: "signature", operation: "sign"},
	"rsa.SignPKCS1v15":   {purpose: "signature", operation: "sign"},
	"rsa.VerifyPSS":      {purpose: "signature", operation: "verify"},
	"rsa.VerifyPKCS1v15": {purpose: "signature", operation: "verify"},
	"rsa.EncryptOAEP":    {purpose: "encryption", operation: "encrypt"},
	"rsa.DecryptOAEP":    {purpose: "encryption", operation: "decrypt"},
	"aes.NewCipher":      {purpose: "encryption", operation: "cipher_initialization", parameter: "aes_literal"},
	"md5.New":            {purpose: "hashing", operation: "hash_initialization"},
	"md5.Sum":            {purpose: "hashing", operation: "digest"},
	"sha-1.New":          {purpose: "hashing", operation: "hash_initialization"},
	"sha-1.Sum":          {purpose: "hashing", operation: "digest"},
	"sha-256.New":        {purpose: "hashing", operation: "hash_initialization"},
	"sha-256.Sum256":     {purpose: "hashing", operation: "digest"},
	"sha-512.New":        {purpose: "hashing", operation: "hash_initialization"},
	"sha-512.Sum512":     {purpose: "hashing", operation: "digest"},
	"hmac.New":           {purpose: "mac", operation: "mac_initialization"},
	"ecdsa.Sign":         {purpose: "signature", operation: "sign"},
	"ecdsa.SignASN1":     {purpose: "signature", operation: "sign"},
	"ecdsa.Verify":       {purpose: "signature", operation: "verify"},
	"ecdsa.VerifyASN1":   {purpose: "signature", operation: "verify"},
	"ed25519.Sign":       {purpose: "signature", operation: "sign"},
	"ed25519.Verify":     {purpose: "signature", operation: "verify"},
}

func goKeySize(parameter string, arguments []ast.Expr) *int {
	if parameter == "rsa_bits" && len(arguments) == 2 {
		if value, ok := ast.Unparen(arguments[1]).(*ast.BasicLit); ok && value.Kind == token.INT {
			if bits, err := strconv.ParseInt(value.Value, 0, 32); err == nil && bits > 0 && bits <= 16384 {
				return new(int(bits))
			}
		}
	}
	if parameter == "aes_literal" && len(arguments) == 1 {
		value, ok := ast.Unparen(arguments[0]).(*ast.CompositeLit)
		if !ok {
			return nil
		}
		typeNode, ok := value.Type.(*ast.ArrayType)
		if !ok || typeNode.Len != nil {
			return nil
		}
		element, ok := typeNode.Elt.(*ast.Ident)
		if !ok || element.Name != "byte" || element.Obj != nil {
			return nil
		}
		for _, item := range value.Elts {
			literal, ok := ast.Unparen(item).(*ast.BasicLit)
			if !ok || literal.Kind != token.INT {
				return nil
			}
			if _, err := strconv.ParseUint(literal.Value, 0, 8); err != nil {
				return nil
			}
		}
		if len(value.Elts) == 16 || len(value.Elts) == 24 || len(value.Elts) == 32 {
			return new(len(value.Elts) * 8)
		}
	}
	return nil
}

func observationEvidence(facts registry.Result, path, language, operation, usage, rule string, start, end int) Evidence {
	var size *int
	if facts.Parameters.KeySizeBits != 0 {
		size = new(facts.Parameters.KeySizeBits)
	}
	return Evidence{
		AssetType: "algorithm", AlgorithmID: facts.AlgorithmID, AssetID: facts.AssetID,
		ParameterSet: facts.Parameters.ParameterSet, KeySizeBits: size,
		Operation: operation, Purpose: facts.Purpose, Language: language, Path: path,
		LineStart: start, LineEnd: end, DetectionMethod: "ast", UsageLevel: usage,
		Confidence: "high", RuleID: rule,
	}
}
