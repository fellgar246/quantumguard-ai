package inventory

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

type labeledCall struct {
	Algorithm string
	Operation string
	Line      int
	End       int
	Bits      int
}

func TestLabeledCryptographicCalls(t *testing.T) {
	for _, fixture := range []struct {
		name     string
		language string
		ext      string
		source   string
		calls    []labeledCall
	}{
		{
			name: "go", language: "go", ext: ".go",
			source: `package fixture
import keys "crypto/rsa"
import digest "crypto/sha256"
import "crypto/aes"
import "crypto/md5"
var decoy = "digest.Sum256(nil): synthetic-source-sentinel"
func observed(bits int) {
 keys.GenerateKey(nil, 2048)
 digest.Sum256(nil)
 aes.NewCipher([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
 keys.GenerateKey(nil, bits)
 aes.NewCipher([]byte{20: 1})
}
func shadowed(keys local, digest local) {
 keys.GenerateKey(nil, 1024)
 digest.Sum256(nil)
}
func block() {
 digest := local{}
 digest.Sum256(nil)
 // keys.GenerateKey(nil, 1024)
}
type local struct{}
func signature() {
 keys.SignPSS(nil, nil, 0, nil, nil)
 keys.EncryptOAEP(nil, nil, nil, nil, nil)
}
`,
			calls: []labeledCall{
				{"rsa", "key_generation", 8, 8, 2048}, {"sha-256", "digest", 9, 9, 0},
				{"aes", "cipher_initialization", 10, 10, 128}, {"rsa", "key_generation", 11, 11, 0},
				{"aes", "cipher_initialization", 12, 12, 0},
				{"rsa", "sign", 25, 25, 0}, {"rsa", "encrypt", 26, 26, 0},
			},
		},
		{
			name: "python", language: "python", ext: ".py",
			source: `from hashlib import sha256 as digest
from hashlib import md5 as imported_only
from cryptography.hazmat.primitives.asymmetric import rsa as keys
from Crypto.Cipher import AES as cipher
import hashlib as hashed
raise RuntimeError("synthetic-source-sentinel")
def observed(value, dynamic_name):
    digest(value)
    keys.generate_private_key(public_exponent=65537,
                              key_size=2048)
    cipher.new(b"sixteen-test-key", 1)
    hashed.new("sha256")
    hashed.new(dynamic_name)
    note = "digest(value)"
    # digest(value)
def parameter_shadow(digest):
    digest(b"")
def local_shadow(value):
    digest(value)
    digest = value
def nested(value):
    def inner():
        return digest(value)
    return inner
def match_shadow(value):
    match value:
        case {"key": digest}:
            digest(value)
import hmac as mac
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.hashes import SHA512 as large_hash
def more(value):
    mac.digest(b"fixture", value, "sha256")
    ed25519.Ed25519PrivateKey.generate()
    large_hash()
`,
			calls: []labeledCall{
				{"sha-256", "hash_initialization", 8, 8, 0}, {"rsa", "key_generation", 9, 10, 2048},
				{"aes", "cipher_initialization", 11, 11, 128}, {"sha-256", "hash_initialization", 12, 12, 0},
				{"sha-256", "hash_initialization", 23, 23, 0},
				{"hmac", "digest", 33, 33, 0}, {"ed25519", "key_generation", 34, 34, 0},
				{"sha-512", "hash_initialization", 35, 35, 0},
			},
		},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			root := t.TempDir()
			sourceAt(t, root, "labeled-source"+fixture.ext, []byte(fixture.source))
			report, err := Scan(t.Context(), root, MaxTimeout)
			if err != nil || report.Status != "completed" {
				t.Fatalf("fixture did not complete: %+v %v", report.Warnings, err)
			}
			expected := make(map[labeledCall]bool, len(fixture.calls))
			for _, call := range fixture.calls {
				expected[call] = true
			}
			truePositive, falsePositive := 0, 0
			for _, evidence := range report.Evidence {
				if evidence.Language != fixture.language || !strings.HasSuffix(evidence.Path, fixture.ext) {
					t.Fatal("evidence does not identify the expected language and source alias")
				}
				if evidence.UsageLevel == "imported" {
					if evidence.KeySizeBits != nil || evidence.Purpose != "unknown" || evidence.Operation != "unknown" {
						t.Fatal("an import claimed a concrete operation, purpose or parameter")
					}
					continue
				}
				bits := 0
				if evidence.KeySizeBits != nil {
					bits = *evidence.KeySizeBits
				}
				call := labeledCall{evidence.AlgorithmID, evidence.Operation, evidence.LineStart, evidence.LineEnd, bits}
				if expected[call] {
					truePositive++
					delete(expected, call)
				} else {
					falsePositive++
					t.Errorf("unexpected call: %+v", call)
				}
			}
			t.Logf("%s corpus: TP=%d FP=%d FN=%d, %d ms", fixture.language, truePositive, falsePositive, len(expected), report.DurationMS)
			if len(expected) != 0 || falsePositive != 0 {
				t.Errorf("unmatched labeled calls: %v", expected)
			}
			payload, err := json.Marshal(report)
			if err != nil || strings.Contains(string(payload), "synthetic-source-sentinel") {
				t.Fatal("report contained source content")
			}
		})
	}
}

func TestPythonUncertainBindingsDoNotProduceCallEvidence(t *testing.T) {
	root := t.TempDir()
	sourceAt(t, root, "shadow.py", []byte(`import hashlib as first
import hashlib as alias
from hashlib import sha256 as digest
raise RuntimeError("synthetic-execution-marker")
alias.sha256 = lambda *_: None
first.sha256(b"demo")
digest(b"demo")
def conditional(flag):
    if flag:
        from hashlib import sha1 as maybe_digest
    maybe_digest(b"demo")
from crypto_interop import not_supported as sha512
sha512(b"demo")
`))
	report, err := Scan(t.Context(), root, MaxTimeout)
	if err != nil || report.Coverage.FilesAnalyzed != 1 {
		t.Fatalf("bounded parser could not read the shadow fixture: %+v %v", report.Warnings, err)
	}
	if len(report.Evidence) != 2 {
		t.Fatalf("expected two import-only observations, got %d", len(report.Evidence))
	}
	for _, item := range report.Evidence {
		if item.UsageLevel != "imported" {
			t.Fatal("an uncertain Python binding produced a call claim")
		}
	}
}

func TestMixedMalformedSyntaxIsAccountedForAndRedacted(t *testing.T) {
	root := t.TempDir()
	sourceAt(t, root, "syntax-go.go", []byte("package fixture\nimport \"crypto/rsa\"\nfunc broken( private-syntax-sentinel"))
	sourceAt(t, root, "00-syntax-python.py", []byte("from hashlib import md5\ninvalid(private-syntax-sentinel"))
	sourceAt(t, root, "healthy.go", []byte("package fixture\nimport \"crypto/rsa\"\n"))
	sourceAt(t, root, "healthy.py", []byte("from hashlib import sha256\nsha256(b'a')\n"))
	sourceAt(t, root, "unsupported.txt", []byte("private-syntax-sentinel"))
	report, err := Scan(t.Context(), root, MaxTimeout)
	if err != nil || report.Status != "partial" || report.Coverage.FilesAnalyzed != 2 || report.Coverage.FilesSkipped != 3 {
		t.Fatalf("mixed fixture did not retain coverage: %+v %+v %v", report.Coverage, report.Warnings, err)
	}
	for _, entry := range report.LanguageCoverage {
		switch entry.Language {
		case "other":
			if entry.UnsupportedFiles != 1 {
				t.Fatalf("unsupported source not accounted for: %+v", entry)
			}
		case "go", "python":
			if entry.ParseErrors != 1 || entry.ParserFailures != 0 || entry.FilesAnalyzed != 1 {
				t.Fatalf("syntax failure not accounted for: %+v", entry)
			}
		default:
			if entry.FilesEligible != 0 {
				t.Fatalf("unexpected input counted in format: %+v", entry)
			}
		}
	}
	for _, item := range report.Evidence {
		if item.Language == "go" && item.UsageLevel != "imported" {
			t.Fatal("invalid Go syntax produced a call claim")
		}
	}
	payload, _ := json.Marshal(report)
	if strings.Contains(string(payload), "private-syntax-sentinel") {
		t.Fatal("raw parse diagnostics escaped in report")
	}
}

func BenchmarkLanguageCalls(b *testing.B) {
	const files, size = 1000, 20 << 20
	for _, fixture := range []struct{ name, extension, header string }{
		{"go", ".go", "package fixture\nimport \"crypto/sha256\"\nvar digest = sha256.Sum256(nil)\n//"},
		{"python", ".py", "import hashlib\nhashlib.sha256(b'fixture')\n#"},
	} {
		b.Run(fixture.name, func(b *testing.B) {
			root := b.TempDir()
			for i := range files {
				length := size / files
				if i < size%files {
					length++
				}
				sourceAt(b, root, fmt.Sprintf("fixture-%04d%s", i, fixture.extension), []byte(fixture.header+strings.Repeat(" ", length-len(fixture.header))))
			}
			b.ReportAllocs()
			b.SetBytes(size)
			b.ResetTimer()
			for range b.N {
				report, err := Scan(b.Context(), root, MaxTimeout)
				if err != nil || report.Status != "completed" || report.Coverage.FilesAnalyzed != files || report.Coverage.BytesRead != size || len(report.Evidence) < files {
					b.Fatalf("expected complete bounded coverage: %+v %v", report.Coverage, err)
				}
				if report.DurationMS >= (60 * time.Second).Milliseconds() {
					b.Fatal("benchmark exceeded the fixture target")
				}
			}
		})
	}
}
