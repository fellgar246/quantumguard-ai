# CycloneDX 1.7 schema provenance

This directory vendors the [CycloneDX specification 1.7.2 release](https://github.com/CycloneDX/specification/releases/tag/1.7.2)
at commit [`349314a9d7671d7d2ca5b711a725f49a73979da6`](https://github.com/CycloneDX/specification/tree/349314a9d7671d7d2ca5b711a725f49a73979da6).
Documents declare `specVersion` `1.7`. The primary schema is `bom-1.7.schema.json` (JSON Schema Draft 7).
The [Apache-2.0 license](LICENSE) is the verbatim upstream license with the OWASP Foundation copyright notice.

The other three files are the complete external `$ref` closure of the primary schema.
They are copied unchanged from the same upstream `schema/` directory. The JSON Signature Format
schema credits Anders Rundgren and the OpenKeyStore project in its Apache-2.0 notice.
The SPDX schema lists identifiers from the [SPDX License List v3.29.0](https://github.com/spdx/license-list-data/tree/v3.29.0).

Run `shasum -a 256 -c SHA256SUMS` from this directory to verify the raw bytes.
Review all external references and rerun `python -m unittest discover -s tests -p test_cbom.py`
from `apps/api` when updating the release, digests or mapping.
