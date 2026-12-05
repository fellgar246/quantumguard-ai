package inventory

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDiscoveryLabeledFormats(t *testing.T) {
	type fixture struct {
		file, format, source string
		want                 []string
		limited              bool
	}
	fixtures := []fixture{
		{
			file: "run.cjs", format: "javascript",
			source: `const { createHash: digest } = require("node:crypto");
const tools = require("crypto");
digest("sha256");
tools.createHmac("sha512", synthetic);
tools.createCipheriv("aes-256-gcm", synthetic, iv);
tools.generateKeyPairSync("ed25519");
function shadowed(digest, tools) { digest("md5"); tools.createHash("sha1"); }
function spoof(require) { const c = require("crypto"); c.createHash("md5"); }
function future() { tools.createHash("md5"); const tools = other; }
const decoy = "tools.createHash('md5'): synthetic-discovery-sentinel";
// tools.createHash("md5");
throw new Error("synthetic-discovery-sentinel");
crypto.subtle.digest("SHA-512", data);
`,
			want: []string{
				"algorithm:sha-256:observed_call:3:0", "algorithm:hmac:observed_call:4:0",
				"algorithm:aes:observed_call:5:256", "algorithm:ed25519:observed_call:6:0",
				"algorithm:sha-512:observed_call:13:0",
			},
		},
		{
			file: "run.tsx", format: "typescript",
			source: `import nodeCrypto, { createHash as makeHash, webcrypto as provider } from "node:crypto";
import type { createHash as erased } from "node:crypto";
import * as local from "./crypto";
nodeCrypto.generateKeyPair("rsa", { modulusLength: 4096 });
const result = <div>{makeHash("sha1")}</div>;
provider.subtle.generateKey({ name: "AES-GCM", length: 128 }, false, ["encrypt"]);
globalThis.crypto.subtle.encrypt({ name: "RSA-OAEP", label: data }, key, data);
const fn = (makeHash: any, globalThis: any) => [makeHash("md5"), globalThis.crypto.subtle.digest("SHA-1", data)];
local.createHash("md5");
erased("md5");
provider.subtle.digest(algorithmFromConfiguration, data);
`,
			want: []string{
				"algorithm:rsa:observed_call:4:4096", "algorithm:sha-1:observed_call:5:0",
				"algorithm:aes:observed_call:6:128", "algorithm:rsa:observed_call:7:0",
			},
			limited: true,
		},
		{
			file: "package.json", format: "npm_manifest",
			source: `{"scripts":{"install":"synthetic-discovery-sentinel"},
"dependencies":{"crypto-js":"^4.2.0","different-crypto-js":"*","jose":"npm:synthetic-alias@1.0.0"},
"devDependencies":{"@noble/hashes":"latest","crypto-js":"^4.2.0"}}`,
			want: []string{
				"library:npm:@noble/hashes:declared_dependency:1:0", "library:npm:crypto-js:declared_dependency:1:0",
			},
			limited: true,
		},
		{
			file: "package-lock.json", format: "npm_lock",
			source: `{"lockfileVersion":3,"packages":{"":{"dependencies":{"@noble/curves":"^2.0.0"}},
"node_modules/crypto-js":{"version":"4.2.0"}}}`,
			want: []string{"library:npm:@noble/curves:declared_dependency:1:0"},
		},
		{
			file: "npm-shrinkwrap.json", format: "npm_lock",
			source:  `{"lockfileVersion":1,"dependencies":{"crypto-js":{"version":"4.2.0"}}}`,
			limited: true,
		},
		{
			file: "go.mod", format: "go_module",
			source: `module fixture.invalid
go 1.26.0
require (
  golang.org/x/crypto v0.44.0 // indirect
  example.invalid/not-crypto v1.0.0
)
require github.com/cloudflare/circl v1.6.3
// require filippo.io/edwards25519 v1.1.0
`,
			want: []string{"library:go:golang.org/x/crypto:declared_dependency:4:0", "library:go:github.com/cloudflare/circl:declared_dependency:7:0"},
		},
		{
			file: "pyproject.toml", format: "python_project",
			source: `[project]
dynamic = ["optional-dependencies"]
dependencies = ["CRYPTOGRAPHY>=46", "unrecognized-lib", "pynacl @ https://synthetic-discovery-sentinel.invalid"]
[tool.synthetic]
unrelated = "pycryptodome"
`,
			want:    []string{"library:pypi:cryptography:declared_dependency:1:0"},
			limited: true,
		},
		{
			file: "requirements.txt", format: "requirements",
			source: `# cryptography
PyNaCl [extra] >=1.5 ; python_version >= "3.12"
pycryptodome==3.23.0
-r synthetic-discovery-sentinel.txt
`,
			want:    []string{"library:pypi:pynacl:declared_dependency:2:0", "library:pypi:pycryptodome:declared_dependency:3:0"},
			limited: true,
		},
		{
			file: "key.tf", format: "terraform",
			source: `# resource "tls_private_key" "decoy" { algorithm = "RSA" }
resource "tls_private_key" "synthetic" {
  algorithm = "RSA"
  rsa_bits = 3072
}
resource "tls_private_key" "curve" {
  algorithm = "ECDSA"
  ecdsa_curve = "P384"
}
resource "tls_private_key" "dynamic" {
  algorithm = var.algorithm
}
`,
			want:    []string{"algorithm:rsa:configured:3:3072", "algorithm:ecdsa:configured:7:0"},
			limited: true,
		},
		{
			file: "nginx.conf", format: "nginx",
			source: `http {
  include synthetic-discovery-sentinel.conf;
  server {
    # ssl_protocols SSLv3;
    ssl_protocols TLSv1.2
                  TLSv1.3;
    set $value "ssl_protocols SSLv3;";
  }
}
`,
			want:    []string{"tls_protocol:tls-1-2:configured:5:0", "tls_protocol:tls-1-3:configured:5:0"},
			limited: true,
		},
	}
	fixtures = append(fixtures, fixture{
		file: "public.crt", format: "certificate", source: testCertificate(t),
		want: []string{"certificate:ed25519:configured:1:256"},
	})

	for _, item := range fixtures {
		t.Run(item.format+"/"+item.file, func(t *testing.T) {
			root := t.TempDir()
			sourceAt(t, root, "synthetic-discovery-sentinel.unknown", []byte("unrecognized file name"))
			sourceAt(t, root, item.file, []byte(item.source))
			report, err := Scan(t.Context(), root, MaxTimeout)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, evidence := range report.Evidence {
				got = append(got, labelDiscovery(evidence))
				if evidence.AlgorithmID == "ecdsa" && evidence.ParameterSet != "p-384" {
					t.Fatal("expected the canonical curve parameter")
				}
			}
			slices.Sort(got)
			slices.Sort(item.want)
			if !slices.Equal(got, item.want) {
				t.Fatalf("evidence differs: got %q, want %q", got, item.want)
			}
			if (report.Status == "partial") != item.limited {
				t.Fatalf("unexpected discovery warnings: %+v", report.Warnings)
			}
			for _, coverage := range report.LanguageCoverage {
				if coverage.Language == item.format && (coverage.FilesAnalyzed < 1 || (coverage.LimitedFiles > 0) != item.limited) {
					t.Fatalf("unexpected format coverage: %+v", coverage)
				}
			}
			raw, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			for _, forbidden := range []string{"synthetic-discovery-sentinel", "public-certificate-fixture", item.file, root} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("private source data appeared in the report")
				}
			}
			t.Logf("labeled patterns: TP=%d FP=0 FN=0", len(item.want))
		})
	}
}

func labelDiscovery(evidence Evidence) string {
	id := evidence.AlgorithmID
	switch evidence.AssetType {
	case "library":
		id = evidence.LibraryID
	case "tls_protocol":
		id = evidence.Protocol
	case "certificate":
		id = evidence.Certificate.PublicKeyAlgorithm
	}
	bits := 0
	if evidence.KeySizeBits != nil {
		bits = *evidence.KeySizeBits
	}
	return fmt.Sprintf("%s:%s:%s:%d:%d", evidence.AssetType, id, evidence.UsageLevel, evidence.LineStart, bits)
}

func TestDiscoveryMalformedMixedAndMutatedInputs(t *testing.T) {
	root := t.TempDir()
	sourceAt(t, root, "a-confused.ts", []byte("import { createHash as hash } from 'node:crypto';\nconst value = hash("))
	sourceAt(t, root, "package.json", []byte(`{"dependencies":{"crypto-js":1}}`))
	sourceAt(t, root, "pyproject.toml", []byte("[project]\ndependencies = ["))
	sourceAt(t, root, "key.tf", []byte("resource \"tls_private_key\" \"bad\" {\n algorithm = \"RSA\""))
	sourceAt(t, root, "unrelated.tf", []byte("decoy = resource \"tls_private_key\" \"pretend\" { algorithm = \"RSA\" }"))
	sourceAt(t, root, "nginx.conf", []byte("http { ssl_protocols TLSv1.2;"))
	sourceAt(t, root, "public.pem", []byte(testCertificate(t)+"-----BEGIN PRIVATE KEY-----\nsynthetic-discovery-sentinel\n-----END PRIVATE KEY-----\n"))
	sourceAt(t, root, "runtime.cjs", []byte(`const a = require("node:crypto");
const b = require("node:crypto");
a.createHash = fake;
b.createHash("md5");
throw new Error("synthetic-discovery-sentinel");
`))
	sourceAt(t, root, "usable.ts", []byte(`import { createHash as hash } from "node:crypto"; hash("sha512");`))
	report, err := Scan(t.Context(), root, MaxTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != "partial" || report.Coverage.FilesAnalyzed != 3 || report.Coverage.FilesSkipped != 6 ||
		len(report.Evidence) != 1 || report.Evidence[0].AlgorithmID != "sha-512" || len(report.Warnings) != 2 ||
		report.Warnings[0] != (Warning{Code: "parse_error", Count: 6}) ||
		report.Warnings[1] != (Warning{Code: "unsupported_construct", Count: 1}) {
		t.Fatalf("unexpected mixed report: %+v, warnings %+v, evidence %+v", report.Coverage, report.Warnings, report.Evidence)
	}
}

func BenchmarkDiscoverySource(b *testing.B) {
	const files, size = 1000, 20 << 20
	for _, ext := range []string{"js", "ts"} {
		b.Run(ext, func(b *testing.B) {
			root := b.TempDir()
			header := "import { createHash as digest } from 'node:crypto';\ndigest('sha256');\n//"
			for index := range files {
				length := size / files
				if index < size%files {
					length++
				}
				sourceAt(b, root, fmt.Sprintf("fixture-%04d.%s", index, ext), []byte(header+strings.Repeat(" ", length-len(header))))
			}
			b.SetBytes(size)
			b.ResetTimer()
			for range b.N {
				report, err := Scan(b.Context(), root, MaxTimeout)
				if err != nil || report.Status != "completed" || report.Coverage.FilesAnalyzed != files ||
					report.Coverage.BytesRead != size || len(report.Evidence) != files {
					b.Fatalf("unexpected benchmark coverage: %+v %v", report.Coverage, err)
				}
				if report.DurationMS >= (60 * time.Second).Milliseconds() {
					b.Fatal("benchmark exceeded the fixture target")
				}
			}
		})
	}
}

func testCertificate(t *testing.T) string {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "public-certificate-fixture.example.invalid"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
