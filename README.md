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

Open the [local web console](http://127.0.0.1:53000/overview) after `make up`. Override the loopback port with `QG_WEB_PORT`. The overview uses synthetic data. **Check API** performs a read-only API readiness check. After editing web source, run `make web-image` before restarting the console.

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
