# QuantumGuard AI

QuantumGuard AI is a local-first workspace for assessing post-quantum cryptography readiness. The foundation includes a Next.js fixture console and a protected application registry backed by FastAPI and PostgreSQL with pgvector.

## Local setup

Use Git, Make, Bash, curl, and Docker with Compose on ARM64 or Linux AMD64. The container images provide Node, Python, Go, and PostgreSQL. Bootstrap downloads pinned images, locked dependencies, and the public vulnerability database.

```sh
make bootstrap
make up
make smoke
make lint typecheck test contracts
make integration
make security security-negative
make down
```

PostgreSQL listens on `127.0.0.1:54329`, and the API listens on `127.0.0.1:58000`. The database and user are both `quantumguard`. The default password is `quantumguard-local-only` for disposable local development. Copy `.env.example` to the ignored `.env` file to override `QG_DB_PORT`, `QG_API_PORT` or `QG_DB_PASSWORD`. Set the password before the first startup because PostgreSQL preserves it in its data volume.

Open the [local web console](http://127.0.0.1:53000/overview) after `make up`. Sign in as an administrator or analyst to see recorded readiness for the active workspace. The [public demo](http://127.0.0.1:53000/demo) shows synthetic data and includes a read-only **Check API** control. Override the loopback port with `QG_WEB_PORT`. After editing web source, run `make web-image` before restarting the console.

`make up` applies Alembic migrations before starting the API. The migration service provisions a separate `quantumguard_api` database role for the running API. To set its local password, set `QG_RUNTIME_DB_PASSWORD` in `.env` to a value distinct from `QG_DB_PASSWORD`. The default credentials are intended for disposable loopback development. Open the console using the exact configured web origin. Set `QG_BROWSER_ORIGIN` only if it differs from `http://127.0.0.1:<QG_WEB_PORT>`.

To try the protected registry in a disposable database, run `make demo` and use the generated local credentials at [Sign in](http://127.0.0.1:53000/login). The admin can switch between two synthetic organizations. The viewer can read the first organization. `make seed` creates those records once in an already running stack. To create your own first organization and admin instead, run `docker compose run --rm --no-deps provision admin "Local workspace" admin@example.test` and enter a password at the prompt.

`make down` retains the database volume. Export or retain the database before downgrading across the identity and asset migration because its downgrade removes those records.

- `GET /health/live` reports that the API process can respond.
- `GET /health/ready` checks PostgreSQL and returns HTTP 503 while it is unavailable.
- `GET /api/v1/openapi.json` serves the versioned [OpenAPI contract](packages/contracts/v1/openapi.json). `make contracts` checks that the committed contract matches the API.

`make integration` uses disposable PostgreSQL to check fresh and incremental migration, rollback, and access restrictions using the runtime database role. `make recovery` stops and restarts the active Compose database to check readiness transitions. Run it against a disposable development environment or in CI.

Language checks and security scans use isolated containers. The Python requirements lock contains runtime dependencies and development tooling. `make bootstrap` refreshes the vulnerability data before offline scans. CI checks both architectures with repository read permissions and no AWS credentials. For local staged secret checks, enable the included hook after bootstrap with `git config core.hooksPath .githooks`.

For browser checks with Node 24.23.0, run `npm ci` and `npm exec -- playwright install --only-shell chromium` from `apps/web`. With the console running, use `QG_TEST_URL=http://127.0.0.1:53000 npm run test:e2e`. For the protected workflow, also set `QG_DEMO_ADMIN_PASSWORD` to the disposable admin password produced by `make seed`.

## Local scanner fixture

After `make bootstrap`, run `make scanner-fixture` for a JSON report from the included synthetic Go source. `make scanner-verify` checks the container policy, validates the Go, Python and discovery fixtures against contract 1.3 and compares repeat runs. Both commands work with the API and database stopped. [Scanner report 1.3](packages/contracts/v1/scanner-report.v1.3.schema.json) · [Scanner report 1.2](packages/contracts/v1/scanner-report.v1.2.schema.json) · [Scanner report 1.1](packages/contracts/v1/scanner-report.v1.1.schema.json) · [Scanner report 1.0](packages/contracts/v1/scanner-report.schema.json).

Run `make scanner-dispatch-verify` to submit a scan through `POST /api/v1/scans`, process the immutable Go fixture with a trusted worker harness, and read the result through `GET /api/v1/scans/{scan_id}`. The test uses disposable PostgreSQL and checks the snapshot digest, grant revalidation, idempotent submission and tenant-scoped report summaries. The harness uses the local Docker socket. The scanner container runs separately with a read-only root, no mounts or network, and resource limits.

After installing the browser test dependencies, run `make scan-console-verify` to exercise the protected console with the isolated Go fixture and disposable PostgreSQL. Open **Crypto inventory** from the navigation or a published scan to filter assets and inspect their redacted evidence. The browser suite covers scans, inventory, findings and readiness. The command removes the test containers and database on exit. Set `QG_CHROMIUM_PATH` to use an installed Chromium executable.

Administrators and analysts can use **TLS analyzer** to queue a B12 job for an authorized fixture endpoint, open the resulting scan and compare classical and hybrid observations for the same endpoint. The view reports the negotiated group, certificate trust, server identity and handshake authentication separately. Run `make tls-console-verify` to check the view with Playwright, disposable PostgreSQL and fresh observations from the B13 lab.

To run a local worker, set a separate `QG_SCAN_WORKER_DB_PASSWORD` and provision it with `docker compose run --rm --no-deps provision scan-worker`. Supply the organization, application and repository UUIDs, the authorized manifest digest and the pinned scanner image ID. Supply every approved binding for that organization before polling.

```sh
docker compose run --rm --no-deps scan-worker "$ORG_ID" --once \
  --binding "$APP_ID" "$REPO_ID" "$SNAPSHOT_DIGEST" "$IMAGE_ID"
```

Use `--once` for a single claim or omit it to poll. The local runner accepts manifest digests and verifies the complete immutable snapshot before launch.

The versioned cryptographic registry normalizes aliases and parameters and records the standards used for each entry. Reports record the registry version and digest. Asset IDs identify the algorithm, parameters and purpose, while the evidence hash also binds the observation to its snapshot and source location. [Catalog](packages/crypto-registry/registry.v1.json) · [Registry schema](packages/contracts/v1/crypto-registry.schema.json).

The fixture runner mounts a synthetic snapshot read-only and runs without networking. The scanner reads repository files as data. Reports use redacted source aliases, physical line ranges and coverage by format. File-level manifest and lockfile evidence uses line 1. `observed_call` describes a call in source syntax. `declared_dependency` describes a library declaration. `configured` describes a literal setting or metadata from a public certificate. Unsupported constructs in supported inputs are counted in `limited_files`. Malformed inputs are counted separately as parse errors. The snapshot digest describes the processed scan manifest. Workspace authorization and attempts against approved snapshots belong to the worker workflow.

| Input | Supported observations |
|---|---|
| Go and Python | Selected direct crypto imports and calls. Python covers module and function scopes. |
| JavaScript and TypeScript, including JSX and TSX | Selected Node crypto and Web Crypto calls through direct imports, constant CommonJS bindings or unshadowed globals. Aliases and lexical shadowing are checked in the scanned file. Algorithm names and parameters come from supported literals. |
| `package.json`, npm lockfile or shrinkwrap v2/v3 | Known cryptographic libraries listed in root dependency sections. External dependency specifiers and legacy lockfile versions are reported as limited. |
| `go.mod`, `pyproject.toml`, `requirements.txt` | Known library declarations in Go `require` directives, static Python project and optional dependency arrays, and simple requirements. Package and environment resolution, included files, and transitive dependency graphs are outside this coverage. |
| Terraform `.tf` and Nginx `.conf` | Literal Terraform `tls_private_key` algorithms and parameters, and literal Nginx `ssl_protocols` values. Templates, includes, Nginx cipher lists and effective TLS policy are outside this coverage. |
| PEM certificates in `.pem`, `.crt` or `.cer` files | Public-key algorithm and size, signature algorithm, validity dates and CA flag. Certificate chains in PEM are read as individual certificates. Mixed private material is rejected. |

The CLI is `quantumguard scan --path DIRECTORY --format json --output -`. Use `--timeout` to lower the default 120-second deadline. For a new output file, use `--output FILE` outside the input directory. Exit codes are `0` for a completed report, `1` for failure without a usable report, `2` for invalid input or policy rejection and `3` for a partial report with usable coverage.

## Local TLS lab

Build and run the opt-in lab with Docker Buildx. The lab image pins Go 1.26.11 and OpenSSL 3.5.10 by digest. Each run creates synthetic certificates, exercises classical `X25519` and hybrid `X25519MLKEM768` on loopback, and checks incompatible groups, trust and server identity.

```sh
make lab-build
make lab
make lab-clean
```

The default platform is the Docker engine's architecture. Set `LAB_PLATFORM=linux/arm64` or `LAB_PLATFORM=linux/amd64` on each command to select a platform. Running the other architecture requires Docker emulation. The build fetches the pinned bases when needed. The lab runs with networking disabled outside loopback and removes its container and temporary certificates when it exits. `make lab-clean` removes an interrupted lab container for the selected platform and keeps the cached image.

After `make bootstrap`, run `make tls-executor-verify` to submit TLS jobs through the API, run the classical and hybrid profiles against synthetic services, and read the stored results from disposable PostgreSQL. The TLS executor runs in a container with network mode `none`. Its designated DNS resolver and TLS services use loopback. The worker uses a shared Unix socket and keeps database credentials outside the executor. The test removes its containers, database and socket volume on exit. [TLS evidence schema](packages/contracts/v1/tls-evidence.schema.json)

With the pinned Go toolchain and a local OpenSSL executable that supports `X25519MLKEM768`, run `QG_TEST_OPENSSL=/path/to/openssl go test -v -run '^TestOpenSSLLoopbackInteroperability$' ./internal/tlscontract` from `services/scanner` to check interoperability with the synthetic loopback server.

## Risk assessments

Register a validated catalog through the local provisioner after migrating PostgreSQL.

```sh
docker compose run --rm --no-deps provision risk-catalog /risk-rules/catalog.v1.yaml
```

Use the printed `version` and `digest` with `POST /api/v1/risk-catalog/activations` as a workspace administrator. `GET /api/v1/risk-catalog/active` returns the active catalog. Administrators and analysts can create an assessment with `POST /api/v1/assessments`, providing the application ID and a scan ID, TLS scan IDs, or both. The sources must belong to that application. The assessment pins the active catalog and exposes its findings through `GET /api/v1/assessments/{id}/findings`.

New assessments require retained source evidence. Existing assessments preserve their rule, snapshot and evidence identifiers after source retention expires. [API contract](packages/contracts/v1/openapi.json)

Open **Findings** from the console navigation or a critical count on the overview. Select an application and assessment, then filter by severity, risk category, disposition or rule ID. The current readiness and critical findings come from the latest assessment. The detail view identifies the pinned rule catalog and snapshot and links to the source evidence.

## Local knowledge ingestion

Run `make knowledge-ingestion-verify` after building the API tools image with `docker compose build api-tools`. The tests use local text, JSON and PDF fixtures without network access.

The ingestion command takes a source ID and version from a reviewed manifest, the original local snapshot, and a private output path. This example runs from `apps/api` with the pinned Python dependencies installed.

```sh
python -m app.knowledge ingest ../../knowledge/manifests/sources.v1.0.0.json \
  cyclonedx-bom-schema 1.7.2 app/cbom/schema/1.7/bom-1.7.schema.json \
  --output /path/to/private/cyclonedx-1.7.2.json
```

The output retains the source terms and digest with the chunks and their citation coordinates. Repeating an identical ingestion preserves the existing result. Use a separate output path for a different revision.

With operator database credentials and migrations applied, `python -m app.knowledge register MANIFEST SOURCE_ID VERSION SNAPSHOT` verifies the bytes and persists the version and its chunks in PostgreSQL. Use `activate MANIFEST SOURCE_ID VERSION` to select the approved version for its source, and `deactivate KIND SOURCE_ID` to retire it. Official and fixture sources have separate namespaces.

Inactive versions retain their chunk text for 30 days by default. Set `--retention-days` at registration to choose a different window. The window starts at registration and restarts on deactivation. Run `purge KIND SOURCE_ID` to remove expired inactive text while preserving source metadata, chunk IDs and citation coordinates. An identical re-registration preserves the original policy and does not restore purged content. Run `make integration` for the disposable PostgreSQL lifecycle tests.

`GET /api/v1/knowledge/sources` lists the active official source versions shared by workspaces. It requires a valid session and `X-QG-Workspace` for the active membership. Results include the publisher, canonical URL, registration manifest version, artifact SHA-256 and usage terms. Use `limit` and the returned `next_cursor` to page through the metadata in source ID order.

With operator database credentials, run `python -m app.knowledge build-index WORKSPACE_ID` to prepare the current official corpus for hybrid retrieval. Use `python -m app.knowledge activate-index WORKSPACE_ID INDEX_ID` with the returned index ID to select the validated generation for that workspace. Rebuild and activate after the official corpus changes. The retrieval tool uses PostgreSQL full-text search and the local deterministic embedding profile.

Run `make knowledge-retrieval-benchmark` to measure citation hits, abstentions and latency against the vendored CycloneDX schema in disposable PostgreSQL. Set `QG_RETRIEVAL_ARCHIVE` to a local directory with the five preserved artifacts from the official manifest to run the full corpus benchmark. The command verifies the pinned bytes and emits the results as JSON.

## Local provider quotas

With migrations applied and operator database credentials, configure both the global and workspace policies before invoking the local provider. Limits apply to calls and tokens per UTC day and estimated cost in microdollars per UTC month. This example allows the deterministic mock under a zero cloud cost limit. Set `WORKSPACE_ID` to the organization UUID.

```sh
python -m app.integrations quota global --daily-calls 50 --daily-tokens 100000 --monthly-microusd 0
python -m app.integrations quota "$WORKSPACE_ID" --daily-calls 20 --daily-tokens 40000 --monthly-microusd 0
```

Run `make bedrock-verify` to replay Converse fixtures in the API tools container with networking disabled. The Bedrock adapter is opt-in under `APP_ENV=cloud-dev` and requires `AWS_ENABLED=true` and `BEDROCK_ENABLED=true`. The operator supplies the approved `AWS_REGION`, `BEDROCK_MODEL_ID`, `BEDROCK_INPUT_TOKEN_BOUND` and the two token rates in microdollars per million tokens. The adapter reserves the configured input bound and requested output cap against both quota policies before opening the SDK client.

## Evidence retention

Evidence and report summaries expire 30 days after publication by default. Set an organization's policy in days with `provision evidence-retention`. Existing scan deadlines are fixed at publication. A policy of zero days expires evidence immediately.

Set a separate `QG_SCAN_RETENTION_DB_PASSWORD` in the local `.env` file and run the following after starting the stack. Use the target organization UUID in `ORG_ID`.

```sh
docker compose run --rm --no-deps provision evidence-retention "$ORG_ID" 14
docker compose run --rm --no-deps provision scan-retention
docker compose run --rm --no-deps scan-retention "$ORG_ID"
```

The last command purges due reports and their observations in bounded batches for that organization. It can be rerun to pick up any reports locked by another purge. Expired evidence and inventory requests return `410 evidence_expired`. Scan status, attempts and the original deadline remain readable after purging.

Organization audit events have a 90-day default. Set their publication policy with `provision audit-retention "$ORG_ID" DAYS` and purge due events separately with `scan-retention "$ORG_ID" --audit`.

### Stored CBOM versions

An administrator or analyst can select **Publish CBOM** on a completed or partial scan with retained evidence. **CBOM explorer** lists versions by application and repository and compares coverage separately from observed asset changes. The API publication route is `POST /api/v1/scans/{scan_id}/cbom-versions`. It returns an immutable version ID. Viewing or downloading stored artifact contents requires a separate, expiring export grant for the member and repository. Use the local provisioner to manage artifact retention and export access.

```sh
docker compose run --rm --no-deps provision artifact-retention "$ORG_ID" 30
docker compose run --rm --no-deps provision cbom-export-grant "$ORG_ID" "$APP_ID" "$REPOSITORY_ID" "$USER_ID" 7
docker compose run --rm --no-deps provision cbom-export-revoke "$ORG_ID" "$APP_ID" "$REPOSITORY_ID" "$USER_ID"
docker compose run --rm --no-deps scan-retention "$ORG_ID" --cbom
```

The artifact deadline defaults to 30 days and is fixed at first publication. A zero-day policy disables new version storage. `--cbom` purges expired content and then removes expiry markers whose replay-protection windows have ended. The scan evidence and audit purge commands have their own deadlines and targets.

## Signed evidence, evaluations, safety gates and observability

All governance, evaluation, safety, observability and IaC policy checks run locally without AWS credentials or external network access:

```sh
make release-verify
```

Individual verification targets:

- **Signed evidence (B24):** `make evidence-verify`, `make evidence-cloud-verify` (Stubber tests for opt-in AWS KMS `ML_DSA_65` / S3), and `make evidence-persistence-verify`. Console routes: `/evidence` and `/evidence/[id]` (simulated signatures are explicitly labeled `Simulated` and rejected when real verification is required).
- **Evaluation harness (B25):** `make eval-verify` (deterministic corpus split, TP/FP/FN/TN precision/recall by language, `N/A` zero-denominator handling, comparability checks and seeded regression failures) and `make eval-persistence-verify`. Console route: `/evaluations`.
- **Adversarial safety gates (B26):** `make adversarial-verify` runs negative probes for `SEC-001` through `SEC-014` and fails closed on any critical regression.
- **Observability, audit & usage (B27):** `make observability-verify` validates sanitized JSON telemetry, tenant-scoped read-only RLS on `audit_events`, `provider_invocations` and `provider_quota_policies`, and `GET /api/v1/audit-events` + `GET /api/v1/usage-summary`. Console route: `/audit`.
- **Optional AWS Terraform (B28):** `make infra-verify` validates pinned Terraform modules under `infra/terraform/`, private encrypted S3, least-privilege IAM/OIDC, `ML_DSA_65` KMS key policy, budget thresholds, absence of always-on compute/network/database stacks, and rejection of noncompliant fixtures. See [AWS deployment and teardown runbook](docs/aws-deployment-runbook.md) and [Release checklist](docs/release-checklist.md).

## Verification status and known limitations

| Capability | Status | Scope and limitations |
|---|---|---|
| Local scanner, CycloneDX 1.7 CBOM, CBOM diff, risk engine & readiness | `verified_local` | Real static scanner and PostgreSQL RLS on synthetic fixtures; unsupported constructs and parse errors are reported explicitly (`partial` / `unknown`). |
| Hybrid TLS laboratory (`X25519` & `X25519MLKEM768`) | `verified_local` | Loopback-only OpenSSL 3.5.10 + Go 1.26.11 lab; no external network scanning by default. |
| Copilot LangGraph workflow, plan validation, human approval & lab remediation | `verified_local` | Uses deterministic local mock provider and local `labs/legacy-python-app` patch/reassessment; live GitHub App draft PRs remain disabled (`GITHUB_WRITE_ENABLED=false`). |
| Signed evidence manifests & console verification | `verified_local` | Canonical v1 manifest, simulated signer, PostgreSQL persistence, KMS/S3 Stubber adapters and Playwright console checks verified locally; live AWS KMS `ML_DSA_65` signing is not yet verified live. |
| Evaluation harness, adversarial safety gates (`SEC-001`..`SEC-014`), audit/usage API & CI gates | `verified_local` | Offline baseline corpus (17 cases, 6 groups) and 14 negative security probes verified locally; corpus expansion toward 100–150 scenarios is tracked for future iterations. |
| Optional AWS Bedrock, KMS `ML_DSA_65`, S3 & Terraform `cloud-dev` apply/teardown | `not_verified_live` | Requires explicit operator account, region, budget and approval; `AWS_ENABLED=false` by default (zero local cloud spend). |
| Manual screen-reader pass (VoiceOver / NVDA) | `not_verified_live` | Automated Playwright accessibility and keyboard checks run in CI; manual assistive-technology verification remains a documented follow-up. |
