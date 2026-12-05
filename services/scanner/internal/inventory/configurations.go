package inventory

import (
	"regexp"
	"strconv"
	"strings"

	"quantumguard/crypto-registry"
)

type configToken struct {
	text   string
	line   int
	quoted bool
}

func configTokens(data []byte, terraform bool) ([]configToken, error) {
	source := string(data)
	var tokens []configToken
	line := 1
	for len(source) > 0 {
		first := source[0]
		switch {
		case first == '\n':
			line++
			source = source[1:]
		case first == ' ' || first == '\t' || first == '\r':
			source = source[1:]
		case first == '#' || terraform && strings.HasPrefix(source, "//"):
			_, source, _ = strings.Cut(source, "\n")
			line++
		case terraform && strings.HasPrefix(source, "/*"):
			comment, rest, closed := strings.Cut(source[2:], "*/")
			if !closed {
				return nil, errSyntax
			}
			line += strings.Count(comment, "\n")
			source = rest
		case terraform && strings.HasPrefix(source, "<<"):
			return nil, errLimited
		default:
			if len(tokens) == 32768 {
				return nil, errParserLimit
			}
			token, consumed, err := readConfigToken(source, line, terraform)
			if err != nil {
				return nil, err
			}
			line += strings.Count(source[:consumed], "\n")
			source = source[consumed:]
			tokens = append(tokens, token)
		}
	}
	return tokens, nil
}

func readConfigToken(source string, line int, terraform bool) (configToken, int, error) {
	first := source[0]
	if strings.ContainsRune("{};=[](),", rune(first)) {
		return configToken{text: source[:1], line: line}, 1, nil
	}
	if first == '"' || !terraform && first == '\'' {
		hasEscape := false
		for i := 1; i < len(source); i++ {
			if source[i] == '\\' {
				hasEscape = true
				i++
				continue
			}
			if source[i] == first {
				value := source[1:i]
				if terraform && (strings.Contains(value, "${") || strings.Contains(value, "%{")) {
					return configToken{}, 0, errLimited
				}
				if hasEscape {
					value = ""
				}
				return configToken{text: value, line: line, quoted: true}, i + 1, nil
			}
			if terraform && source[i] == '\n' {
				break
			}
		}
		return configToken{}, 0, errSyntax
	}
	end := 0
	for end < len(source) {
		if !terraform && strings.HasPrefix(source[end:], "${") {
			_, _, closed := strings.Cut(source[end+2:], "}")
			if !closed {
				return configToken{}, 0, errSyntax
			}
			end += strings.IndexByte(source[end:], '}') + 1
			continue
		}
		if strings.ContainsRune(" \t\r\n{};=[](),#\"'", rune(source[end])) ||
			terraform && (strings.HasPrefix(source[end:], "//") || strings.HasPrefix(source[end:], "/*")) {
			break
		}
		end++
	}
	if end == 0 {
		return configToken{}, 0, errLimited
	}
	return configToken{text: source[:end], line: line}, end, nil
}

func punctuation(token configToken, value string) bool {
	return !token.quoted && token.text == value
}

var tlsProtocols = map[string]string{
	"SSLv2": "ssl-2", "SSLv3": "ssl-3", "TLSv1": "tls-1-0", "TLSv1.1": "tls-1-1", "TLSv1.2": "tls-1-2", "TLSv1.3": "tls-1-3",
}

func protocolEvidence(protocol, language, path, rule string, line, end int) Evidence {
	return Evidence{
		AssetType: "tls_protocol", Protocol: protocol, AssetID: normalizedHash([]string{"tls_protocol", protocol}),
		Operation: "protocol_configuration", Purpose: "unknown", Language: language, Path: path,
		LineStart: line, LineEnd: end, DetectionMethod: "configuration",
		UsageLevel: "configured", Confidence: "high", RuleID: rule,
	}
}

func parseNginx(path string, source []byte, remaining int) ([]Evidence, bool, error) {
	tokens, err := configTokens(source, false)
	if err != nil {
		return nil, false, err
	}
	result := records{remaining: remaining}
	start := 0
	var contexts []string
	for index, token := range tokens {
		switch {
		case punctuation(token, "{"):
			if index == start || tokens[start].quoted {
				return nil, false, errSyntax
			}
			contexts = append(contexts, tokens[start].text)
		case punctuation(token, "}"):
			if index != start || len(contexts) == 0 {
				return nil, false, errSyntax
			}
			contexts = contexts[:len(contexts)-1]
		case punctuation(token, ";"):
			if index == start || tokens[start].quoted {
				return nil, false, errSyntax
			}
			directive := tokens[start]
			switch directive.text {
			case "include", "ssl_ciphers", "ssl_conf_command":
				result.limited = true
			case "ssl_protocols":
				if !nginxProtocolContext(contexts) || index == start+1 {
					result.limited = true
					break
				}
				seen := make(map[string]bool)
				for _, value := range tokens[start+1 : index] {
					protocol := tlsProtocols[value.text]
					if protocol == "" {
						result.limited = true
					} else if !seen[protocol] {
						seen[protocol] = true
						result.add(protocolEvidence(protocol, "nginx", path, "DISC-NGINX-TLS-001", directive.line, token.line))
					}
				}
			}
		default:
			continue
		}
		start = index + 1
	}
	if len(contexts) != 0 || start != len(tokens) {
		return nil, false, errSyntax
	}
	return result.result()
}

func nginxProtocolContext(contexts []string) bool {
	switch len(contexts) {
	case 0:
		return true // A file can be an included directive fragment.
	case 1:
		return contexts[0] == "http" || contexts[0] == "stream" || contexts[0] == "server"
	case 2:
		return (contexts[0] == "http" || contexts[0] == "stream") && contexts[1] == "server"
	default:
		return false
	}
}

var hclIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

func topLevelHCLBlock(header []configToken) bool {
	if len(header) == 0 || header[0].quoted || !hclIdentifier.MatchString(header[0].text) {
		return false
	}
	for _, label := range header[1:] {
		if !label.quoted && !hclIdentifier.MatchString(label.text) {
			return false
		}
	}
	return header[0].text != "resource" || len(header) == 3
}

func parseTerraform(catalog *registry.Registry, path string, source []byte, remaining int) ([]Evidence, bool, error) {
	tokens, err := configTokens(source, true)
	if err != nil {
		return nil, false, err
	}
	result := records{remaining: remaining}
	var stack []string
	resourceStart, headerStart := -1, 0
	for index, token := range tokens {
		if token.quoted {
			continue
		}
		switch token.text {
		case "{", "[", "(":
			if len(stack) == 0 {
				header := tokens[headerStart:index]
				if token.text != "{" || !topLevelHCLBlock(header) {
					return nil, false, errSyntax
				}
				if punctuation(header[0], "resource") {
					resourceType := header[1].text
					if resourceType == "tls_private_key" {
						resourceStart = index + 1
					} else if strings.HasPrefix(resourceType, "tls_") {
						result.limited = true
					}
				}
			}
			stack = append(stack, token.text)
		case "}", "]", ")":
			if len(stack) == 0 || !matchingDelimiters(stack[len(stack)-1], token.text) {
				return nil, false, errSyntax
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				if resourceStart >= 0 {
					recordTerraformKey(&result, catalog, path, tokens[resourceStart:index])
					resourceStart = -1
				}
				headerStart = index + 1
			}
		}
	}
	if len(stack) != 0 || headerStart != len(tokens) {
		return nil, false, errSyntax
	}
	return result.result()
}

func matchingDelimiters(open, close string) bool {
	return open == "{" && close == "}" || open == "[" && close == "]" || open == "(" && close == ")"
}

func recordTerraformKey(result *records, catalog *registry.Registry, path string, tokens []configToken) {
	fields := make(map[string]configToken)
	depth := 0
	for index, token := range tokens {
		if token.quoted {
			continue
		}
		if depth == 0 && (index == 0 || tokens[index-1].line < token.line) &&
			(token.text == "algorithm" || token.text == "rsa_bits" || token.text == "ecdsa_curve") &&
			index+1 < len(tokens) && punctuation(tokens[index+1], "=") {
			if _, exists := fields[token.text]; exists || index+2 >= len(tokens) {
				result.limited = true
				return
			}
			value := tokens[index+2]
			if index+3 < len(tokens) && tokens[index+3].line == value.line {
				value.text = ""
			}
			fields[token.text] = value
		}
		switch token.text {
		case "{", "[", "(":
			depth++
		case "}", "]", ")":
			depth--
		}
	}
	algorithm := fields["algorithm"]
	canonical := map[string]string{"RSA": "rsa", "ECDSA": "ecdsa", "ED25519": "ed25519"}[algorithm.text]
	if !algorithm.quoted || canonical == "" {
		result.limited = true
		return
	}
	var size *int
	parameter := ""
	if field, present := fields["rsa_bits"]; canonical == "rsa" && present {
		value, err := strconv.Atoi(field.text)
		if err == nil && !field.quoted && value > 0 && value <= 16384 {
			size = &value
		} else {
			result.limited = true
		}
	}
	if field, present := fields["ecdsa_curve"]; canonical == "ecdsa" && present {
		parameter = map[string]string{"P224": "p-224", "P256": "p-256", "P384": "p-384", "P521": "p-521"}[field.text]
		if !field.quoted || parameter == "" {
			parameter = ""
			result.limited = true
		}
	}
	facts := catalog.Normalize(registry.Observation{Algorithm: canonical, Purpose: "unknown", KeySizeBits: size, ParameterSet: parameter})
	if facts.Status != registry.Known {
		result.limited = true
		facts = catalog.Normalize(registry.Observation{Algorithm: canonical, Purpose: "unknown"})
	}
	if facts.Status == registry.Known {
		evidence := observationEvidence(facts, path, "terraform", "key_generation", "configured", "DISC-TF-KEY-001", algorithm.line, algorithm.line)
		evidence.DetectionMethod = "configuration"
		result.add(evidence)
	}
}
