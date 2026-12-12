"""Persist canonical signed evidence manifests, artifact payloads and detached signatures."""

from alembic import op

revision = "0026_signed_evidence"
down_revision = "0025_lab_remediations"

DIGEST = "~ '^sha256:[0-9a-f]{64}$'"


def upgrade() -> None:
    op.execute(f"""
        CREATE TABLE quantumguard.signed_artifacts (
            organization_id uuid NOT NULL,
            id uuid NOT NULL,
            application_id uuid NOT NULL,
            repository_id uuid,
            snapshot_id text NOT NULL,
            source_run_id uuid,
            subject_kind text NOT NULL CHECK (subject_kind IN (
                'cbom_export',
                'cbom_diff',
                'tls_observation',
                'risk_assessment',
                'migration_plan_revision',
                'approval_record',
                'remediation_reassessment'
            )),
            subject_object_id uuid NOT NULL,
            manifest_bytes bytea NOT NULL CHECK (octet_length(manifest_bytes) BETWEEN 1 AND 4096),
            manifest_sha256 text NOT NULL CHECK (
                manifest_sha256 {DIGEST}
                AND manifest_sha256 = 'sha256:' || encode(sha256(manifest_bytes), 'hex')
            ),
            manifest_bytes_length integer NOT NULL CHECK (
                manifest_bytes_length = octet_length(manifest_bytes)
            ),
            key_id text NOT NULL CHECK (key_id ~ '^[a-zA-Z0-9][a-zA-Z0-9:._/@-]{{2,255}}$'),
            provider text NOT NULL CHECK (provider IN ('mock', 'aws_kms')),
            mode text NOT NULL CHECK (mode IN ('simulated', 'real')),
            algorithm text NOT NULL CHECK (algorithm IN ('MOCK_HMAC_SHA256', 'ML_DSA_65')),
            CHECK (
                (provider = 'mock' AND mode = 'simulated' AND algorithm = 'MOCK_HMAC_SHA256')
                OR (provider = 'aws_kms' AND mode = 'real' AND algorithm = 'ML_DSA_65')
            ),
            created_by uuid NOT NULL,
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (organization_id, id),
            FOREIGN KEY (organization_id, application_id)
                REFERENCES quantumguard.applications (organization_id, id),
            FOREIGN KEY (organization_id, created_by)
                REFERENCES quantumguard.memberships (organization_id, user_id)
        );
        CREATE INDEX signed_artifacts_listing ON quantumguard.signed_artifacts
            (organization_id, created_at DESC, id DESC);
        CREATE INDEX signed_artifacts_subject ON quantumguard.signed_artifacts
            (organization_id, subject_kind, subject_object_id);

        CREATE TABLE quantumguard.signed_artifact_payloads (
            organization_id uuid NOT NULL,
            signed_artifact_id uuid NOT NULL,
            artifact_id text NOT NULL CHECK (artifact_id ~ '^[a-z0-9][a-z0-9._-]{{0,63}}$'),
            kind text NOT NULL CHECK (kind IN (
                'cbom',
                'cbom_diff',
                'tls_evidence',
                'risk_assessment',
                'migration_plan',
                'approval_binding',
                'remediation_patch',
                'remediation_reassessment'
            )),
            media_type text NOT NULL CHECK (
                media_type ~ '^[a-z0-9][a-z0-9!#$&^_.+-]{{0,63}}/[a-z0-9][a-z0-9!#$&^_.+-]{{0,127}}$'
            ),
            size_bytes integer NOT NULL CHECK (size_bytes >= 0 AND size_bytes = octet_length(payload)),
            sha256 text NOT NULL CHECK (
                sha256 {DIGEST}
                AND sha256 = 'sha256:' || encode(sha256(payload), 'hex')
            ),
            payload bytea NOT NULL,
            PRIMARY KEY (organization_id, signed_artifact_id, artifact_id),
            FOREIGN KEY (organization_id, signed_artifact_id)
                REFERENCES quantumguard.signed_artifacts (organization_id, id)
        );

        CREATE TABLE quantumguard.artifact_signatures (
            organization_id uuid NOT NULL,
            signed_artifact_id uuid NOT NULL,
            signature_bytes bytea NOT NULL CHECK (octet_length(signature_bytes) BETWEEN 1 AND 16384),
            manifest_sha256 text NOT NULL CHECK (manifest_sha256 {DIGEST}),
            key_id text NOT NULL CHECK (key_id ~ '^[a-zA-Z0-9][a-zA-Z0-9:._/@-]{{2,255}}$'),
            provider text NOT NULL CHECK (provider IN ('mock', 'aws_kms')),
            mode text NOT NULL CHECK (mode IN ('simulated', 'real')),
            algorithm text NOT NULL CHECK (algorithm IN ('MOCK_HMAC_SHA256', 'ML_DSA_65')),
            CHECK (
                (provider = 'mock' AND mode = 'simulated' AND algorithm = 'MOCK_HMAC_SHA256')
                OR (provider = 'aws_kms' AND mode = 'real' AND algorithm = 'ML_DSA_65')
            ),
            signed_by uuid NOT NULL,
            signed_at timestamptz NOT NULL,
            PRIMARY KEY (organization_id, signed_artifact_id),
            FOREIGN KEY (organization_id, signed_artifact_id)
                REFERENCES quantumguard.signed_artifacts (organization_id, id),
            FOREIGN KEY (organization_id, signed_by)
                REFERENCES quantumguard.memberships (organization_id, user_id)
        );

        CREATE FUNCTION quantumguard.reject_signed_evidence_mutation() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'Signed evidence records are append-only.' USING ERRCODE = '55000';
        END $$;
    """)
    for table in ("signed_artifacts", "signed_artifact_payloads", "artifact_signatures"):
        op.execute(f"""
            ALTER TABLE quantumguard.{table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE quantumguard.{table} FORCE ROW LEVEL SECURITY;
            GRANT SELECT ON quantumguard.{table} TO quantumguard_api;
            CREATE TRIGGER signed_evidence_append_only
                BEFORE UPDATE OR DELETE OR TRUNCATE ON quantumguard.{table}
                FOR EACH STATEMENT EXECUTE FUNCTION quantumguard.reject_signed_evidence_mutation();
        """)
    op.execute("""
        GRANT INSERT (
            organization_id, id, application_id, repository_id, snapshot_id,
            source_run_id, subject_kind, subject_object_id, manifest_bytes,
            manifest_sha256, manifest_bytes_length, key_id, provider, mode,
            algorithm, created_by, created_at
        ) ON quantumguard.signed_artifacts TO quantumguard_api;
        GRANT INSERT (
            organization_id, signed_artifact_id, artifact_id, kind, media_type,
            size_bytes, sha256, payload
        ) ON quantumguard.signed_artifact_payloads TO quantumguard_api;
        GRANT INSERT (
            organization_id, signed_artifact_id, signature_bytes, manifest_sha256,
            key_id, provider, mode, algorithm, signed_by, signed_at
        ) ON quantumguard.artifact_signatures TO quantumguard_api;

        CREATE POLICY signed_artifact_owner ON quantumguard.signed_artifacts TO quantumguard_api
            USING (organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid)
            WITH CHECK (
                organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid
                AND created_by = NULLIF(current_setting('qg.user', true), '')::uuid
            );
        CREATE POLICY signed_artifact_payload_owner ON quantumguard.signed_artifact_payloads TO quantumguard_api
            USING (organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid)
            WITH CHECK (organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid);
        CREATE POLICY artifact_signature_owner ON quantumguard.artifact_signatures TO quantumguard_api
            USING (organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid)
            WITH CHECK (
                organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid
                AND signed_by = NULLIF(current_setting('qg.user', true), '')::uuid
            );
    """)


def downgrade() -> None:
    op.execute("""
        DROP TABLE quantumguard.artifact_signatures,
            quantumguard.signed_artifact_payloads,
            quantumguard.signed_artifacts;
        DROP FUNCTION quantumguard.reject_signed_evidence_mutation();
    """)
