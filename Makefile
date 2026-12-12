.DEFAULT_GOAL := help
COMPOSE := docker compose
RUN := $(COMPOSE) run --rm --no-deps --pull never
SCANNER_PYTHON := $(CURDIR)/services/scanner/internal/inventory/python_ast.py
export LAB_PLATFORM

.PHONY: help bootstrap up down seed demo test lint typecheck smoke contracts integration recovery security security-negative web-image scanner-image scanner-tools-image scanner-fixture scanner-verify scanner-dispatch-verify scan-console-verify dashboard-benchmark tls-console-verify tls-contract-verify tls-persistence-verify tls-executor-verify lab-build lab lab-clean risk-rules-verify knowledge-manifest-verify knowledge-ingestion-verify knowledge-retrieval-verify knowledge-retrieval-benchmark provider-verify bedrock-verify
.PHONY: agent-contract-verify agent-checkpoint-verify migration-plan-verify migration-plan-persistence-verify migration-plan-api-verify copilot-console-verify
.PHONY: approval-verify approval-persistence-verify approval-console-verify
.PHONY: remediation-verify remediation-persistence-verify remediation-dispatch-verify remediation-console-verify
.PHONY: evidence-verify evidence-cloud-verify evidence-persistence-verify eval-verify eval-persistence-verify adversarial-verify observability-verify infra-verify release-verify evidence-console-verify governance-console-verify

help:
	@printf '%s\n' 'bootstrap          Fetch pinned images, dependencies and security data' \
		'up                 Migrate PostgreSQL and start the local API and web console' \
		'web-image          Rebuild the Next.js console from the current source' \
		'down               Stop services and retain the database volume' \
		'lint / typecheck   Check the initial language modules' \
		'test               Run baseline unit tests without network access' \
		'scanner-fixture    Inventory Go crypto imports in the isolated synthetic fixture' \
		'scanner-verify     Verify the runner policy, reference evidence and scanner contract' \
		'scanner-dispatch-verify  Verify authorized worker dispatch in disposable PostgreSQL' \
		'scan-console-verify  Verify the scan console with the isolated fixture and disposable PostgreSQL' \
		'dashboard-benchmark  Measure scoped API requests with 100 applications and 10,000 assets' \
		'tls-console-verify  Verify the TLS analyzer with the B13 lab and disposable PostgreSQL' \
		'tls-contract-verify  Check the TLS evidence schema with isolated loopback fixtures' \
		'tls-persistence-verify  Verify TLS jobs with loopback evidence and disposable PostgreSQL' \
		'tls-executor-verify  Run live DNS and TLS fixtures in a loopback-only sandbox with disposable PostgreSQL' \
		'lab-build / lab / lab-clean  Build, run, or clean up the opt-in synthetic TLS lab' \
		'risk-rules-verify  Validate the risk catalog and replay local inventory and TLS fixtures' \
		'knowledge-manifest-verify  Check the official source manifest and local snapshot fixtures offline' \
		'knowledge-ingestion-verify  Check stable chunks and provenance with offline fixtures' \
		'knowledge-retrieval-verify  Check citation, source and embedding contracts offline' \
		'knowledge-retrieval-benchmark  Measure citation hits and latency in disposable PostgreSQL' \
		'provider-verify    Verify structured provider outcomes and mock usage offline' \
		'bedrock-verify     Verify Bedrock Converse with SDK stubs and network disabled' \
		'agent-contract-verify  Check scoped agent reads, execution limits and abstention offline' \
		'agent-checkpoint-verify  Verify durable agent resume and authorized reads in disposable PostgreSQL' \
		'migration-plan-verify  Check plan validation and immutable hashes with offline fixtures' \
		'migration-plan-persistence-verify  Check scoped revision and validation storage in disposable PostgreSQL' \
		'migration-plan-api-verify  Check migration plan routes and scoped replays in disposable PostgreSQL' \
		'copilot-console-verify  Check revision review and validation with Playwright and disposable PostgreSQL' \
		'approval-verify    Check approval bindings and lifecycle precedence offline' \
		'approval-persistence-verify  Check approval eligibility, expiry, staleness and claims in disposable PostgreSQL' \
		'approval-console-verify  Check the approval queue and review with Playwright and disposable PostgreSQL' \
		'remediation-verify  Check lab templates, fixture guards and fixed checks offline' \
		'remediation-persistence-verify  Check claims, revalidation and append-only remediation facts in disposable PostgreSQL' \
		'remediation-dispatch-verify  Rescan the rendered lab patch with the scanner and compare CBOMs' \
		'remediation-console-verify  Check the remediation review with Playwright and disposable PostgreSQL' \
		'evidence-verify    Check signed evidence manifests, key trust and simulated verification offline' \
		'evidence-cloud-verify  Check guarded KMS ML-DSA-65 and private S3 adapters with botocore stubs offline' \
		'evidence-persistence-verify  Check signed evidence storage, signing and verification in disposable PostgreSQL' \
		'eval-verify        Validate the B25 evaluation corpus, split policy and offline baseline cases' \
		'eval-persistence-verify  Check evaluation run storage and read-only API in disposable PostgreSQL' \
		'adversarial-verify  Run B26 SEC-001..SEC-014 adversarial safety gates offline' \
		'observability-verify  Check B27 audit timeline, usage ledger and telemetry in disposable PostgreSQL' \
		'evidence-console-verify   Check evidence signing and verification in Playwright and disposable PostgreSQL' \
		'smoke              Check the running web console, API and migrated database' \
		'contracts          Verify the checked-in OpenAPI contract' \
		'integration        Test migrations and transactions in disposable PostgreSQL' \
		'recovery           Stop and restart the database to check API readiness' \
		'security           Scan dependencies, secrets and Python source' \
		'security-negative  Verify the secret gate blocks a synthetic credential' \
		'seed               Provision two synthetic organizations in the local database' \
		'demo               Start the local stack and seed synthetic organizations'

bootstrap:
	$(COMPOSE) pull db
	$(COMPOSE) build --pull api-tools web scanner scanner-fixture
	bash scripts/security.sh bootstrap

up:
	$(RUN) api-tools python -m app.settings
	$(COMPOSE) up --detach --wait --wait-timeout 90 --pull never api web

web-image:
	$(COMPOSE) build web

scanner-image:
	$(COMPOSE) build scanner-fixture

scanner-tools-image:
	$(COMPOSE) build scanner

scanner-fixture:
	@$(RUN) -T scanner-fixture

scanner-verify: scanner-image
	bash scripts/verify-scanner-fixture.sh

scanner-dispatch-verify:
	$(COMPOSE) --profile integration --profile dispatch build scanner-dispatch-fixture
	@project=qg-b09-test-$$$$; \
	image=$$(docker image inspect --format '{{.Id}}' quantumguard-dispatch-fixture:local) || exit 1; \
	trap '$(COMPOSE) -p "$$project" --profile integration --profile dispatch down --timeout 5' EXIT; \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test && \
	$(COMPOSE) -p "$$project" --profile integration --profile dispatch run -T --rm --no-deps --pull never \
		-e "QG_TEST_SCANNER_IMAGE=$$image" api-dispatch-test

scan-console-verify: web-image
	$(COMPOSE) --profile integration --profile dispatch build scanner-dispatch-fixture
	bash scripts/verify-scan-console.sh

dashboard-benchmark:
	@project=qg-dashboard-bench-$$$$; \
	trap '$(COMPOSE) -p "$$project" --profile integration down --timeout 5' EXIT; \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test && \
	$(COMPOSE) -p "$$project" --profile integration run -T --rm --no-deps --pull never api-db-test \
		sh -ec 'alembic upgrade head && python -m integration.benchmark_dashboard'

tls-console-verify: web-image lab-build
	$(COMPOSE) --profile integration --profile dispatch build scanner-dispatch-fixture
	bash scripts/verify-scan-console.sh tls.spec.ts

down:
	$(COMPOSE) down

seed:
	$(RUN) provision demo

demo: up
	$(MAKE) seed

lint: web-image scanner-tools-image
	$(RUN) api-tools ruff check --no-cache app migrations tests integration
	$(RUN) --volume "$(SCANNER_PYTHON):/parser.py:ro" api-tools ruff check --no-cache --config pyproject.toml /parser.py
	$(RUN) scanner sh -ec 'files=$$(gofmt -l . ../../packages/crypto-registry); if [ -n "$$files" ]; then printf "%s\n" "$$files"; exit 1; fi; go vet ./... quantumguard/crypto-registry'
	$(RUN) scanner node --check internal/inventory/node_ast.cjs
	$(RUN) web-tools npm run lint

typecheck: web-image
	$(RUN) api-tools mypy --cache-dir /tmp/mypy app migrations tests integration
	$(RUN) web-tools npm run typecheck

test: web-image scanner-tools-image
	$(RUN) api-tools
	$(RUN) web-tools npm test
	$(RUN) scanner

smoke:
	$(COMPOSE) port db 5432 | grep -E '^127\.0\.0\.1:[0-9]+$$'
	@address=$$($(COMPOSE) port db 5432) && bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$$1"' quantumguard-smoke "$${address##*:}"
	$(COMPOSE) exec -T db psql -X -v ON_ERROR_STOP=1 -U quantumguard -d quantumguard -Atc "SELECT current_setting('server_version_num')::integer / 10000 || ':' || extversion FROM pg_extension WHERE extname = 'vector'" | grep -Fx '17:0.8.7'
	@address=$$($(COMPOSE) port api 8000) && curl --noproxy '*' -fsS --max-time 8 "http://$$address/health/live" && printf '\n' && curl --noproxy '*' -fsS --max-time 8 "http://$$address/health/ready" && printf '\n'
	@address=$$($(COMPOSE) port web 3000) && curl --noproxy '*' -fsS --max-time 8 -o /dev/null "http://$$address/overview" && curl --noproxy '*' -fsS --max-time 8 "http://$$address/api/health" && printf '\n'

contracts:
	$(RUN) -T api-tools python -m app.openapi | diff - packages/contracts/v1/openapi.json
	$(RUN) -T api-tools python -m app.scanner_contract schema | diff - packages/contracts/v1/scanner-report.schema.json
	$(RUN) -T api-tools python -m app.scanner_contract schema-1.1 | diff - packages/contracts/v1/scanner-report.v1.1.schema.json
	$(RUN) -T api-tools python -m app.scanner_contract schema-1.2 | diff - packages/contracts/v1/scanner-report.v1.2.schema.json
	$(RUN) -T api-tools python -m app.scanner_contract schema-1.3 | diff - packages/contracts/v1/scanner-report.v1.3.schema.json
	cmp apps/api/app/tls-evidence.schema.json packages/contracts/v1/tls-evidence.schema.json
	$(RUN) -T api-tools python -m app.risk schema | diff - packages/contracts/v1/risk-rule-catalog.schema.json
	$(RUN) -T api-tools python -m app.knowledge schema | diff - packages/contracts/v1/knowledge-source-manifest.schema.json
	$(RUN) -T api-tools python -m app.knowledge retrieval-schema request | diff - packages/contracts/v1/knowledge-retrieval-request.schema.json
	$(RUN) -T api-tools python -m app.knowledge retrieval-schema result | diff - packages/contracts/v1/knowledge-retrieval-result.schema.json
	$(RUN) -T api-tools python -m app.integrations request | diff - packages/contracts/v1/provider-request.schema.json
	$(RUN) -T api-tools python -m app.integrations outcome | diff - packages/contracts/v1/provider-outcome.schema.json
	$(RUN) -T api-tools python -m app.agents state | diff - packages/contracts/v1/agent-run-state.schema.json
	$(RUN) -T api-tools python -m app.agents tool-call | diff - packages/contracts/v1/agent-tool-call.schema.json
	$(RUN) -T api-tools python -m app.agents tool-result | diff - packages/contracts/v1/agent-tool-result.schema.json
	$(RUN) -T api-tools python -m app.migration_plans schema | diff - packages/contracts/v1/migration-plan-revision.schema.json
	$(RUN) -T api-tools python -m app.approvals schema | diff - packages/contracts/v1/approval-binding.schema.json
	$(RUN) -T api-tools python -m app.evidence manifest-schema | diff - packages/contracts/v1/evidence-manifest.schema.json
	$(RUN) -T api-tools python -m app.evidence signature-schema | diff - packages/contracts/v1/detached-signature.schema.json
	$(RUN) -T api-tools python -m app.evidence trusted-key-schema | diff - packages/contracts/v1/trusted-key.schema.json
	$(RUN) -T api-tools python -m app.evaluations schema | diff - packages/contracts/v1/evaluation-corpus.schema.json
	$(RUN) -T api-tools python -m app.evaluations report-schema | diff - packages/contracts/v1/evaluation-report.schema.json
	$(RUN) -T api-tools python -m app.evaluations adversarial-schema | diff - packages/contracts/v1/adversarial-gate-report.schema.json

migration-plan-verify:
	$(RUN) -T api-tools python -m unittest discover -s tests -p 'test_migration_plan_*.py'
	node apps/api/tests/verify_migration_plan_hash.mjs

migration-plan-persistence-verify:
	@set -eu; project=qg-plan-storage-$$$$; \
	trap '$(COMPOSE) -p "$$project" --profile integration down --timeout 5' EXIT; \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test; \
	$(COMPOSE) -p "$$project" --profile integration run -T --rm --no-deps --pull never api-db-test \
		python -m unittest integration.test_migration_plan_store

migration-plan-api-verify:
	@set -eu; project=qg-plan-api-$$$$; \
	trap '$(COMPOSE) -p "$$project" --profile integration down --timeout 5' EXIT; \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test; \
	$(COMPOSE) -p "$$project" --profile integration run -T --rm --no-deps --pull never api-db-test \
		python -m unittest integration.test_migration_plan_routes integration.test_migration_plan_generation

copilot-console-verify: web-image
	bash scripts/verify-copilot-console.sh

approval-verify:
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_approval_contract.py

approval-persistence-verify:
	@set -eu; project=qg-approvals-$$$$; \
	trap '$(COMPOSE) -p "$$project" --profile integration down --timeout 5' EXIT; \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test; \
	$(COMPOSE) -p "$$project" --profile integration run -T --rm --no-deps --pull never api-db-test \
		python -m unittest integration.test_approvals

approval-console-verify: web-image
	bash scripts/verify-copilot-console.sh approvals.spec.ts

remediation-verify:
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_remediation_lab.py

remediation-persistence-verify:
	@set -eu; project=qg-remediations-$$$$; \
	trap '$(COMPOSE) -p "$$project" --profile integration down --timeout 5' EXIT; \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test; \
	$(COMPOSE) -p "$$project" --profile integration run -T --rm --no-deps --pull never api-db-test \
		python -m unittest integration.test_remediations

# Render the reviewed patch offline, build a pinned image from the rendered tree and
# rescan both the base and the patched fixture with the isolated scanner.
remediation-dispatch-verify:
	$(COMPOSE) --profile integration --profile dispatch build scanner-python-dispatch-fixture
	@set -eu; project=qg-remediation-dispatch-$$$$; scratch=$$(mktemp -d); \
	trap '$(COMPOSE) -p "$$project" --profile integration down --timeout 5; rm -rf "$$scratch"' EXIT; \
	base=$$($(RUN) -T api-tools python -m app.remediations snapshot --lab-root /labs --fixture legacy-python-app); \
	$(RUN) -T --volume "$$scratch:/render" api-tools python -m app.remediations render \
		--lab-root /labs --template lab-python-digest-sha256 --version 1.0.0 \
		--base-snapshot "$$base" --output /render/tree; \
	docker build --quiet --build-context "snapshot=$$scratch/tree" --target remediation-fixture \
		-f services/scanner/Dockerfile -t quantumguard-remediation-fixture:local . >/dev/null; \
	base_image=$$(docker image inspect --format '{{.Id}}' quantumguard-python-dispatch-fixture:local); \
	patched_image=$$(docker image inspect --format '{{.Id}}' quantumguard-remediation-fixture:local); \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test; \
	$(COMPOSE) -p "$$project" --profile integration --profile dispatch run -T --rm --no-deps --pull never \
		-e "QG_TEST_LAB_BASE_IMAGE=$$base_image" -e "QG_TEST_LAB_PATCHED_IMAGE=$$patched_image" \
		api-dispatch-test python -m unittest integration.test_remediation_dispatch

remediation-console-verify: web-image
	QG_CONSOLE_FIXTURE_MODULE=integration.remediation_console_fixture \
	QG_CONSOLE_POLICY_FILE=tests/fixtures/remediations/lab-policy.v1.json \
	bash scripts/verify-copilot-console.sh remediations.spec.ts

evidence-verify:
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_signed_evidence.py
	node apps/api/tests/verify_evidence_manifest.mjs

evidence-cloud-verify:
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_kms_s3_evidence.py

eval-verify:
	$(RUN) -T api-tools python -m app.evaluations run /evaluations/datasets/baseline.v1.json
	$(RUN) -T api-tools python -m unittest discover -s tests -p 'test_evaluation_*.py'

adversarial-verify:
	$(RUN) -T api-tools python -m app.evaluations adversarial /evaluations/adversarial/controls.v1.json
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_adversarial_safety.py

observability-verify:
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_observability.py
	@set -eu; project=qg-obs-db-$$$$; \
	trap '$(COMPOSE) -p "$$project" --profile integration down --timeout 5' EXIT; \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test; \
	$(COMPOSE) -p "$$project" --profile integration run -T --rm --no-deps --pull never api-db-test \
		python -m unittest integration.test_audit_and_usage_api integration.test_postgresql

infra-verify:
	$(RUN) -T --volume "$(CURDIR):/repo:ro" -e QG_REPO_ROOT=/repo api-tools python /repo/scripts/verify-infra-policy.py --repo-root /repo
	$(RUN) -T --volume "$(CURDIR):/repo:ro" -e QG_REPO_ROOT=/repo api-tools python -m unittest discover -s tests -p test_infra_policy.py

release-verify: contracts lint typecheck test evidence-verify evidence-cloud-verify eval-verify adversarial-verify infra-verify observability-verify

eval-persistence-verify:
	@set -eu; project=qg-eval-db-$$$$; \
	trap '$(COMPOSE) -p "$$project" --profile integration down --timeout 5' EXIT; \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test; \
	$(COMPOSE) -p "$$project" --profile integration run -T --rm --no-deps --pull never api-db-test \
		python -m unittest integration.test_evaluation_runs_store integration.test_postgresql

evidence-persistence-verify:
	@set -eu; project=qg-evidence-$$$$; \
	trap '$(COMPOSE) -p "$$project" --profile integration down --timeout 5' EXIT; \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test; \
	$(COMPOSE) -p "$$project" --profile integration run -T --rm --no-deps --pull never api-db-test \
		python -m unittest integration.test_signed_evidence_store

evidence-console-verify: web-image
	QG_CONSOLE_FIXTURE_MODULE=integration.evidence_console_fixture \
	QG_CONSOLE_POLICY_FILE=tests/fixtures/remediations/lab-policy.v1.json \
	bash scripts/verify-copilot-console.sh evidence.spec.ts

governance-console-verify: web-image
	QG_CONSOLE_FIXTURE_MODULE=integration.governance_console_fixture \
	bash scripts/verify-copilot-console.sh governance.spec.ts

agent-contract-verify:
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_agent_boundary.py

agent-checkpoint-verify:
	@set -eu; project=qg-agent-checkpoints-$$$$; \
	trap '$(COMPOSE) -p "$$project" --profile integration down --timeout 5' EXIT; \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test; \
	$(COMPOSE) -p "$$project" --profile integration run -T --rm --no-deps --pull never api-db-test \
		python -m unittest integration.test_agent_checkpoints integration.test_agent_reads integration.test_agent_knowledge integration.test_agent_workflow integration.test_agent_routes integration.test_scan_inventory

provider-verify:
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_provider_contract.py

bedrock-verify:
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_bedrock.py

risk-rules-verify:
	$(RUN) -T api-tools python -m app.risk validate /risk-rules/catalog.v1.yaml
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_risk_rules.py

knowledge-manifest-verify:
	$(RUN) -T --volume "$(CURDIR)/knowledge/manifests:/knowledge-manifests:ro" api-tools python -m app.knowledge verify \
		/knowledge-manifests/sources.v1.0.0.json cyclonedx-bom-schema 1.7.2 app/cbom/schema/1.7/bom-1.7.schema.json
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_knowledge_manifest.py

knowledge-ingestion-verify: knowledge-manifest-verify
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_knowledge_ingest.py

knowledge-retrieval-verify:
	$(RUN) -T api-tools python -m unittest discover -s tests -p test_knowledge_retrieval_contract.py

knowledge-retrieval-benchmark:
	@set -eu; project=qg-retrieval-bench-$$$$; \
	set --; \
	if [ -n "$${QG_RETRIEVAL_ARCHIVE:-}" ]; then \
		test -d "$$QG_RETRIEVAL_ARCHIVE"; set -- --volume "$$QG_RETRIEVAL_ARCHIVE:/knowledge-archives:ro"; \
	fi; \
	trap '$(COMPOSE) -p "$$project" --profile integration down --timeout 5' EXIT; \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test; \
	$(COMPOSE) -p "$$project" --profile integration run -T --rm --no-deps --pull never "$$@" \
		--volume "$(CURDIR)/knowledge/manifests:/knowledge-manifests:ro" \
		--volume "$(CURDIR)/evaluations/datasets:/retrieval-datasets:ro" \
		api-db-test python -m integration.benchmark_retrieval

tls-contract-verify:
	bash -o pipefail -c '$(RUN) -T scanner go test -json -count=1 ./internal/tlscontract | $(RUN) -T --volume "$(CURDIR)/scripts/check-tls-evidence.py:/check-tls-evidence.py:ro" --volume "$(CURDIR)/packages/contracts/v1/tls-evidence.schema.json:/tls-evidence.schema.json:ro" api-tools python /check-tls-evidence.py /tls-evidence.schema.json'

tls-persistence-verify:
	bash scripts/verify-tls-persistence.sh

tls-executor-verify:
	bash scripts/verify-tls-executor.sh

lab-build:
	bash scripts/tls-lab.sh build

lab:
	bash scripts/tls-lab.sh run

lab-clean:
	bash scripts/tls-lab.sh clean

integration:
	@project=qg-b02-test-$$$$; \
	trap '$(COMPOSE) -p "$$project" --profile integration down --timeout 5' EXIT; \
	$(COMPOSE) -p "$$project" --profile integration up --detach --wait --wait-timeout 90 --pull never db-test && \
	$(COMPOSE) -p "$$project" --profile integration run -T --rm --no-deps --pull never api-db-test

recovery:
	bash scripts/check-db-recovery.sh

security:
	bash scripts/security.sh scan
	$(RUN) api-tools bandit -q -r app migrations
	$(RUN) --volume "$(SCANNER_PYTHON):/parser.py:ro" api-tools bandit -q /parser.py

security-negative:
	bash scripts/security.sh negative
