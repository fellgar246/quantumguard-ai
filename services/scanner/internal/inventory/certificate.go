package inventory

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
)

const certificateStart = "-----BEGIN CERTIFICATE-----"
const certificateEnd = "-----END CERTIFICATE-----"

func parseCertificate(path string, source []byte, remaining int) ([]Evidence, bool, error) {
	lines := bytes.Split(source, []byte{'\n'})
	result := records{remaining: remaining}
	for index := 0; index < len(lines); index++ {
		line := bytes.TrimSpace(lines[index])
		if len(line) == 0 {
			continue
		}
		if !bytes.Equal(line, []byte(certificateStart)) {
			// Reject the whole input when it contains material other than public certificates.
			return nil, false, errLimited
		}
		start := index
		index++
		for index < len(lines) && !bytes.Equal(bytes.TrimSpace(lines[index]), []byte(certificateEnd)) {
			if bytes.HasPrefix(bytes.TrimSpace(lines[index]), []byte("-----")) {
				return nil, false, errSyntax
			}
			index++
		}
		if index == len(lines) {
			return nil, false, errSyntax
		}
		block, rest := pem.Decode(bytes.Join(lines[start:index+1], []byte{'\n'}))
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, false, errSyntax
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || cert.NotBefore.Year() < 1 || cert.NotAfter.Year() > 9999 || cert.NotAfter.Before(cert.NotBefore) {
			return nil, false, errSyntax
		}
		result.add(publicCertificateEvidence(path, cert, start+1, index+1))
	}
	if len(result.evidence) == 0 && !result.truncated {
		return nil, false, errLimited
	}
	return result.result()
}

func publicCertificateEvidence(path string, cert *x509.Certificate, start, end int) Evidence {
	algorithm, size := "unknown", 0
	switch publicKey := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		algorithm, size = "rsa", publicKey.N.BitLen()
	case *ecdsa.PublicKey:
		algorithm, size = "ecdsa", publicKey.Curve.Params().BitSize
	case ed25519.PublicKey:
		algorithm, size = "ed25519", len(publicKey)*8
	}
	var keySize *int
	if size > 0 && size <= 16384 {
		keySize = &size
	}
	signature := "unknown"
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		signature = strings.ToLower(cert.SignatureAlgorithm.String())
	}
	return Evidence{
		AssetType: "certificate", AssetID: normalizedHash([]string{"certificate", fingerprint(cert.Raw)}),
		KeySizeBits: keySize, Operation: "certificate_metadata", Purpose: "unknown",
		Language: "certificate", Path: path, LineStart: start, LineEnd: end,
		DetectionMethod: "certificate", UsageLevel: "configured", Confidence: "high", RuleID: "DISC-X509-PUBLIC-001",
		Certificate: &CertificateMetadata{PublicKeyAlgorithm: algorithm, SignatureAlgorithm: signature,
			NotBefore: cert.NotBefore.UTC(), NotAfter: cert.NotAfter.UTC(), IsCA: cert.IsCA},
	}
}
