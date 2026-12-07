"""Seed policy-generated findings and readiness for the disposable console."""

import json
from hashlib import sha256

from app.scanner_contract import DiscoveryEvidence
from integration.dashboard_console_fixture import dashboard_report, seed_assessments
from integration.test_scan_evidence import algorithm_observation


def main() -> None:
    completed = dashboard_report(0, critical=False, partial=False)
    partial = dashboard_report(1, critical=True, partial=True)
    rsa_asset = "sha256:" + sha256(b"fixture-rsa").hexdigest()
    pqc_observations = [
        DiscoveryEvidence.model_validate(
            algorithm_observation(line)
            | {
                "asset_id": rsa_asset,
                "algorithm_id": "rsa",
                "purpose": "key_establishment",
                "operation": "derive",
            }
        )
        for line in range(2, 14)
    ]
    alpha_report = partial.model_copy(
        update={"evidence": [*partial.evidence, *pqc_observations]}
    )
    beta_report = completed.model_copy(
        update={
            "evidence": [
                DiscoveryEvidence.model_validate(
                    algorithm_observation(1)
                    | {
                        "asset_id": rsa_asset,
                        "algorithm_id": "rsa",
                        "purpose": "signature",
                        "operation": "sign",
                    },
                )
            ]
        }
    )
    print(
        json.dumps(
            seed_assessments(
                "findings@console.example",
                "1.0.17",
                [
                    ("Findings Alpha", "Alpha payments", [completed, alpha_report]),
                    ("Findings Beta", "Beta archive", [beta_report]),
                ],
            )
        )
    )


if __name__ == "__main__":
    main()
