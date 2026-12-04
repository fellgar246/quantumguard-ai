.DEFAULT_GOAL := help
COMPOSE := docker compose
RUN := $(COMPOSE) run --rm --no-deps --pull never

.PHONY: help bootstrap up down seed demo test lint typecheck smoke security security-negative

help:
	@printf '%s\n' 'bootstrap          Fetch pinned images, dependencies and security data' \
		'up                 Validate the local profile and start PostgreSQL' \
		'down               Stop services and retain the database volume' \
		'lint / typecheck   Check the initial language modules' \
		'test               Run baseline unit tests without network access' \
		'smoke              Check the running database and the pgvector package' \
		'security           Scan dependencies, secrets and Python source' \
		'security-negative  Verify the secret gate blocks a synthetic credential' \
		'seed / demo        Reserved for later blocks'

bootstrap:
	$(COMPOSE) pull db scanner
	$(COMPOSE) build --pull api web
	bash scripts/security.sh bootstrap

up:
	$(RUN) api python -m app.local_profile
	$(COMPOSE) up --detach --wait --wait-timeout 90 --pull never db

down:
	$(COMPOSE) down

seed demo:
	@printf '%s\n' 'make $@ is unavailable in B01.' >&2
	@exit 2

lint:
	$(RUN) api ruff check --no-cache app tests
	$(RUN) scanner sh -ec 'files=$$(gofmt -l .); if [ -n "$$files" ]; then printf "%s\n" "$$files"; exit 1; fi; go vet ./...'
	$(RUN) web node --check test/bootstrap.test.mjs

typecheck:
	$(RUN) api mypy --cache-dir /tmp/mypy app tests
	$(RUN) web node /tools/node_modules/typescript/bin/tsc --noEmit

test:
	$(RUN) api
	$(RUN) web
	$(RUN) scanner

smoke:
	$(COMPOSE) port db 5432 | grep -E '^127\.0\.0\.1:[0-9]+$$'
	@address=$$($(COMPOSE) port db 5432) && bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$$1"' quantumguard-smoke "$${address##*:}"
	$(COMPOSE) exec -T db psql -X -v ON_ERROR_STOP=1 -U quantumguard -d quantumguard -Atc "SELECT current_setting('server_version_num')::integer / 10000 || ':' || default_version FROM pg_available_extensions WHERE name = 'vector'" | grep -Fx '17:0.8.7'

security:
	bash scripts/security.sh scan
	$(RUN) api bandit -q -r app

security-negative:
	bash scripts/security.sh negative
