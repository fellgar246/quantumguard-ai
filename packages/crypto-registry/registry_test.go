package registry

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestGoldenNormalization(t *testing.T) {
	registry, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	aes128, aes256 := 128, 256
	golden := []struct {
		name   string
		input  Observation
		id     string
		params Parameters
	}{
		{"compact digest alias", Observation{Algorithm: " SHA256 ", Purpose: "hashing"}, "sha-256", Parameters{}},
		{"SHA-2 digest alias", Observation{Algorithm: "SHA_2_256", Purpose: "hashing"}, "sha-256", Parameters{}},
		{"sized AES alias", Observation{Algorithm: "AES-128", Purpose: "encryption"}, "aes", Parameters{KeySizeBits: 128}},
		{"AES with explicit bits", Observation{Algorithm: "AES", Purpose: "encryption", KeySizeBits: &aes128}, "aes", Parameters{KeySizeBits: 128}},
		{"different AES size", Observation{Algorithm: "AES", Purpose: "encryption", KeySizeBits: &aes256}, "aes", Parameters{KeySizeBits: 256}},
		{"finite-field agreement", Observation{Algorithm: "Diffie-Hellman", Purpose: "key_establishment"}, "dh", Parameters{}},
		{"X25519", Observation{Algorithm: "X25519", Purpose: "key_establishment"}, "x25519", Parameters{}},
		{"canonical curve", Observation{Algorithm: "ECDSA", Purpose: "signature", ParameterSet: "P256"}, "ecdsa", Parameters{ParameterSet: "p-256"}},
		{"ML-KEM", Observation{Algorithm: "ML_KEM_768", Purpose: "key_establishment"}, "ml-kem-768", Parameters{}},
		{"ML-DSA", Observation{Algorithm: "MLDSA65", Purpose: "signature"}, "ml-dsa-65", Parameters{}},
		{"SLH-DSA parameter set", Observation{Algorithm: "SLH-DSA-SHAKE-192f", Purpose: "signature"}, "slh-dsa", Parameters{ParameterSet: "shake-192f"}},
		{"hybrid", Observation{Algorithm: "X25519-ML-KEM-768", Purpose: "key_establishment"}, "x25519mlkem768", Parameters{}},
	}
	assets := make(map[string]string)
	for _, item := range golden {
		t.Run(item.name, func(t *testing.T) {
			result := registry.Normalize(item.input)
			if result.Status != Known || result.AlgorithmID != item.id || result.Purpose != item.input.Purpose || result.Parameters != item.params || result.AssetID == "" {
				t.Fatalf("unexpected normalization: %+v", result)
			}
			assets[item.name] = result.AssetID
		})
	}
	const aesAsset = "sha256:093bed231eb718c76087a9d88f9e61f837c73e8f4ca6dde67e9cca44bf6d7983"
	if assets["compact digest alias"] != assets["SHA-2 digest alias"] || assets["sized AES alias"] != aesAsset || assets["AES with explicit bits"] != aesAsset {
		t.Fatal("equivalent observations did not keep the same stable identity")
	}
	if assets["different AES size"] == aesAsset || assets["ML-KEM"] == assets["ML-DSA"] || assets["hybrid"] == assets["X25519"] || assets["hybrid"] == assets["ML-KEM"] {
		t.Fatal("distinct parameter sizes or algorithms converged")
	}
	rsaEncryption := registry.Normalize(Observation{Algorithm: "RSA", Purpose: "encryption"})
	rsaSignature := registry.Normalize(Observation{Algorithm: "RSA", Purpose: "signature"})
	if rsaEncryption.AssetID == rsaSignature.AssetID {
		t.Fatal("distinct RSA purposes should preserve distinct identities")
	}
}

func TestUnknownValuesRemainExplicitAndRedacted(t *testing.T) {
	registry, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	unsupported, conflicting := 64, 256
	for _, item := range []struct {
		value Observation
		id    string
		code  string
	}{
		{Observation{Algorithm: "private source sentinel"}, Unknown, "unknown_algorithm"},
		{Observation{Algorithm: "Kyber768"}, Unknown, "unknown_algorithm"},
		{Observation{Algorithm: "X25519Kyber768Draft00"}, Unknown, "unknown_algorithm"},
		{Observation{Algorithm: "SHA-512/256"}, Unknown, "unknown_algorithm"},
		{Observation{Algorithm: "AES", KeySizeBits: &unsupported}, "aes", "unsupported_parameter"},
		{Observation{Algorithm: "AES-128", KeySizeBits: &conflicting}, "aes", "parameter_conflict"},
		{Observation{Algorithm: "SLH-DSA-SHAKE-192f", ParameterSet: "sha2-192s"}, "slh-dsa", "parameter_conflict"},
		{Observation{Algorithm: "ML-KEM-768", Purpose: "signature"}, "ml-kem-768", "unsupported_purpose"},
		{Observation{Algorithm: "ML-DSA-65", Purpose: "key_establishment"}, "ml-dsa-65", "unsupported_purpose"},
	} {
		result := registry.Normalize(item.value)
		if result.Status != Unknown || result.Reason != item.code || result.AlgorithmID != item.id || result.Purpose != Unknown || result.AssetID != "" {
			t.Fatalf("unexpected unresolved outcome: %+v", result)
		}
		encoded, err := json.Marshal(result)
		if err != nil || bytes.Contains(encoded, []byte("private source sentinel")) {
			t.Fatal("unresolved result leaked an unrecognized raw value")
		}
	}
	if matched, ok := registry.LookupGoImport("crypto/sha256"); !ok || matched.AlgorithmID != "sha-256" || matched.Purpose != Unknown {
		t.Fatal("import matching must keep purpose unresolved")
	}
	if _, ok := registry.LookupGoImport("fixture.example/crypto/sha256"); ok {
		t.Fatal("import matching must use the exact registered path")
	}
}

func TestInvalidCatalogIsRejected(t *testing.T) {
	for name, malformed := range map[string][]byte{
		"major version":              bytes.Replace(embeddedCatalog, []byte("1.0.0"), []byte("2.0.0"), 1),
		"alias collision":            bytes.Replace(embeddedCatalog, []byte("AES-128"), []byte("MD_5"), 1),
		"ambiguous parameter sets":   bytes.Replace(embeddedCatalog, []byte(`"p-224",`), []byte(`"p256",`), 1),
		"unlisted alias parameter":   bytes.Replace(embeddedCatalog, []byte(`"key_size_bits": 128`), []byte(`"key_size_bits": 0`), 1),
		"unexpected property":        bytes.Replace(embeddedCatalog, []byte(`"algorithms":`), []byte(`"extra": true, "algorithms":`), 1),
		"untrusted reference scheme": bytes.Replace(embeddedCatalog, []byte("https://"), []byte("http://"), 1),
		"trailing document":          []byte(strings.TrimSpace(string(embeddedCatalog)) + " {}"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(malformed); err == nil {
				t.Fatal("malformed registry was accepted")
			}
		})
	}
}
