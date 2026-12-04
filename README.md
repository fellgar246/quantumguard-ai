# QuantumGuard AI

QuantumGuard AI is a local-first workspace for assessing post-quantum cryptography readiness. B01 provides the development environment and initial language checks.

## Local setup

Use Git, Make, and Docker with Compose on ARM64 or Linux AMD64. The container images provide Node, Python, Go, and PostgreSQL. Bootstrap downloads pinned images, locked tooling, and the public vulnerability database.

```sh
make bootstrap
make up
make smoke
make lint typecheck test
make security security-negative
make down
```

PostgreSQL with pgvector is the only running service in B01. It listens on `127.0.0.1:54329`. The database and user are both `quantumguard`. The default password is `quantumguard-local-only` for disposable local development. If the port is busy or you need a separate password, copy `.env.example` to the ignored `.env` file and set `QG_DB_PORT` or `QG_DB_PASSWORD` before the first startup. PostgreSQL preserves the initial password in its data volume.

`make smoke` checks database health and the installed pgvector version. The extension is activated in B02. `make down` retains the data volume. `make seed` and `make demo` return an unavailable message until their owning blocks implement them.

Language checks and security scans use isolated containers. The Python requirements lock contains development tooling. `make bootstrap` refreshes the vulnerability data before offline scans. CI checks both architectures with repository read permissions and no AWS credentials. For local staged secret checks, enable the included hook after bootstrap with `git config core.hooksPath .githooks`.
