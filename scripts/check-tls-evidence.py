"""Validate TLS fixture evidence from the scanner's go test JSON stream."""

import json
import sys
from copy import deepcopy
from pathlib import Path

from jsonschema import Draft202012Validator


def main() -> None:
    schema = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)
    evidence = {}
    for line in sys.stdin:
        event = json.loads(line)
        if event.get("Action") != "output":
            continue
        _, marker, payload = event["Output"].partition("tls-evidence ")
        if marker:
            document = json.loads(payload)
            validator.validate(document)
            evidence[event["Test"]] = document

    hybrid = evidence["TestLoopbackEvidence/hybrid"]
    wrong_ca = evidence["TestLoopbackEvidence/wrong_ca"]
    blocked = evidence["TestFixtureScopeRevalidation/prohibited_address"]
    omitted_group = evidence["TestVerifiedHandshakeWithoutGroupEvidence"]
    invalid = {
        "failed trust with a verified outcome": hybrid | {"certificate_trust": "failed"},
        "negotiation from a failed certificate check": wrong_ca | {"negotiation": hybrid["negotiation"]},
        "handshake algorithm inferred from certificate signature": hybrid | {"handshake_authentication": "Ed25519"},
        "certificate export from a blocked attempt": blocked | {"certificate_chain": hybrid["certificate_chain"]},
        "group claim without an observation": omitted_group | {"key_establishment": "confirmed_hybrid"},
        "confirmed profile with the wrong group": hybrid | {"profile_id": "tls13-x25519-v1"},
        "raw certificate bytes": hybrid | {"raw_certificate": "synthetic"},
    }
    wrong_group_id = deepcopy(hybrid)
    wrong_group_id["negotiation"]["group"]["id"] = 29
    invalid["mismatched named-group code and name"] = wrong_group_id
    for label, candidate in invalid.items():
        if validator.is_valid(candidate):
            raise SystemExit(f"TLS schema accepted {label}")
    print(f"Validated {len(evidence)} TLS fixture results and rejected {len(invalid)} invalid variants.")


if __name__ == "__main__":
    main()
