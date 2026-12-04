# QuantumGuard AI

QuantumGuard AI is a local-first workspace for assessing post-quantum cryptography readiness. The foundation includes a Next.js fixture console, a local FastAPI service and PostgreSQL with pgvector.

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

`make up` applies Alembic migrations before starting the API. The baseline creates the `quantumguard` schema and activates pgvector. If those objects already exist outside Alembic, migration fails and leaves them in place. `make down` retains the data volume.

- `GET /health/live` reports that the API process can respond.
- `GET /health/ready` checks PostgreSQL and returns HTTP 503 while it is unavailable.
- `GET /api/v1/openapi.json` serves the versioned [OpenAPI contract](packages/contracts/v1/openapi.json). `make contracts` checks that the committed contract matches the API.

`make integration` uses disposable PostgreSQL to check fresh and incremental migration, downgrade and rollback. `make recovery` stops and restarts the active Compose database to check readiness transitions. Run it against a disposable development environment or in CI. `make seed` and `make demo` remain reserved for their owning blocks.

Language checks and security scans use isolated containers. The Python requirements lock contains runtime dependencies and development tooling. `make bootstrap` refreshes the vulnerability data before offline scans. CI checks both architectures with repository read permissions and no AWS credentials. For local staged secret checks, enable the included hook after bootstrap with `git config core.hooksPath .githooks`.

For browser checks with Node 24.23.0, run `npm ci` and `npm exec -- playwright install --only-shell chromium` from `apps/web`. With the console running, use `QG_TEST_URL=http://127.0.0.1:53000 npm run test:e2e`.
