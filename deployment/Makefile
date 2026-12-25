# Makefile — Suspicious platform
#
# Usage:
#   make help             → list all targets
#   make install          → first-time interactive setup (recommended)
#   make init             → non-interactive setup (network, certs, env check)
#   make demo             → local demo with sample mails (plain HTTP, no Vault)
#   make deploy           → zero-downtime rolling deploy
#   make upgrade          → same as deploy (alias for clarity)
#   make up               → start all services
#   make redeploy         → force-recreate containers (picks up new images)
#   make down             → stop all containers
#   make check-updates    → compare running images vs registry

-include .env
FEEDER_CONFIG := $(or $(FEEDER_PATH),../email-feeder)/config.json

# Optional services follow COMPOSE_PROFILES in .env; see docker-compose.yml.
# No --profile here: it would replace that list.
COMPOSE         := docker compose --env-file .env
SCRIPTS         := ./scripts

BACKUP_DIR      := ./backups
TIMESTAMP       := $(shell date +%Y%m%d_%H%M%S)
BACKUP_FILE     := $(BACKUP_DIR)/$(MYSQL_DATABASE)_$(TIMESTAMP).sql.gz

BOLD  := $(shell tput bold 2>/dev/null || true)
GREEN := $(shell tput setaf 2 2>/dev/null || true)
RESET := $(shell tput sgr0 2>/dev/null || true)
OK    := @echo "$(GREEN)$(BOLD)✓$(RESET)"

define require_script
	@test -x $(1) || (echo "Missing or non-executable: $(1)" && exit 1)
endef

.PHONY: help install init install-hooks up down build pull deploy upgrade redeploy restart \
        migrate seed-config collectstatic createsuperuser \
        backup-db restore-db \
        logs status shell db-shell \
        create-certs network demo clean prune \
        secrets-init db-auth-check db-auth-migrate network-check check-secrets check-updates provision-vault seed-vault-secrets unseal

# ---------------------------------------------------------------------------
# Help
# ---------------------------------------------------------------------------

help:
	@echo ""
	@echo "$(BOLD)Suspicious — available targets$(RESET)"
	@echo ""
	@echo "$(BOLD)Getting started$(RESET)"
	@echo "  install          Interactive setup wizard (recommended for new installs)"
	@echo "  init             Non-interactive setup (network, certs, config files)"
	@echo "  demo             Local demo from a fresh checkout: example config, build, start, sample mails"
	@echo ""
	@echo "$(BOLD)Deployment$(RESET)"
	@echo "  deploy           Zero-downtime rolling deploy (pull → migrate → restart)"
	@echo "  upgrade          Alias for deploy"
	@echo "  up               Start all services and apply migrations (no pull)"
	@echo "  redeploy [s=<svc>]  Force-recreate containers (picks up new images)"
	@echo "  install-hooks    Configure git core.hooksPath -> .githooks (commit-msg validator)"
	@echo "  provision-vault  Enable KV+AppRole in Vault, write role/secret IDs to .env"
	@echo "  seed-vault-secrets  Write secret env vars into Vault KV (suspicious/<key>)"
	@echo "  unseal           Unseal Vault: type the unseal keys at a hidden prompt (run by up/deploy)"
	@echo "  down             Stop and remove containers (data preserved)"
	@echo "  restart          Restart all running services"
	@echo "  build            Build local images"
	@echo "  pull             Pull remote images without restarting"
	@echo ""
	@echo "$(BOLD)Django$(RESET)"
	@echo "  migrate          Run database migrations"
	@echo "  seed-config      Seed runtime config from settings.json into the DB"
	@echo "  collectstatic    Collect static files"
	@echo "  createsuperuser  Create a Django superuser interactively"
	@echo ""
	@echo "$(BOLD)Database$(RESET)"
	@echo "  backup-db        Dump MariaDB to ./backups/ (gzipped, timestamped)"
	@echo "  restore-db f=<file>   Restore from a .sql.gz dump"
	@echo ""
	@echo "$(BOLD)Diagnostics$(RESET)"
	@echo "  secrets-init     Generate missing data-service secrets (.env, .env.data)"
	@echo "  db-auth-check    Verify Redis/Elasticsearch/Chroma enforce authentication"
	@echo "  network-check    Verify each service sits only on the networks it needs"
	@echo "  db-auth-migrate  One-time upgrade of an existing stack to authenticated data services"
	@echo "  check-secrets    Verify no placeholder secrets remain in .env"
	@echo "  check-updates    Compare running image digests vs registry"
	@echo "  logs [s=<svc>]   Follow logs — all or one service"
	@echo "  status           Show container health and status"
	@echo "  shell            Open bash in the web container"
	@echo "  db-shell         Open a MariaDB shell"
	@echo ""
	@echo "$(BOLD)Cleanup$(RESET)"
	@echo "  clean            Remove stopped containers"
	@echo "  prune            Remove ALL unused Docker resources (irreversible)"
	@echo ""

# ---------------------------------------------------------------------------
# Getting started
# ---------------------------------------------------------------------------

## Interactive installer — guides through all config, then starts the stack
install:
	@python3 install.py

## One command to a local demo: config from the examples, build, start, sample mails (plain HTTP, no Vault).
## `DEMO_SKIP_UP=1 make demo` only loads the demo into a stack that is already up. See docs/getting-started/demo-mails.md
demo:
	@bash $(SCRIPTS)/demo.sh

## Non-interactive setup (called automatically by install.py)
init:
	$(call require_script,$(SCRIPTS)/init.sh)
	@echo "$(BOLD)Initializing project…$(RESET)"
	@$(SCRIPTS)/init.sh
	$(OK) "Initialization complete."

## Provision Vault: enable KV v2 + AppRole, write role/secret IDs to .env.
## Standalone (not chained into init) so `make init` still works without a
## running Vault. Requires VAULT_ADDR + VAULT_TOKEN in the environment.
provision-vault:
	$(call require_script,$(SCRIPTS)/provision-vault.sh)
	@$(SCRIPTS)/provision-vault.sh
	$(OK) "Vault provisioned."

## Seed secrets into Vault KV v2 (suspicious/<dotted-key>, field "value").
## Values come from exported env vars (SECRET_KEY, DB_PASSWORD, …) — never a
## committed file. Requires VAULT_ADDR + VAULT_TOKEN in the environment.
seed-vault-secrets:
	$(call require_script,$(SCRIPTS)/seed-vault-secrets.sh)
	@$(SCRIPTS)/seed-vault-secrets.sh
	$(OK) "Secrets seeded into Vault."

## Wire the repo .githooks (Conventional Commits validator etc.) for this clone.
install-hooks:
	@cd ../ && git config core.hooksPath .githooks
	$(OK) "git core.hooksPath -> .githooks"

## Create the Docker bridge network (idempotent)
network:
	@docker network create \
		--driver bridge \
		--subnet $(NETWORK_SUBNET) \
		--gateway $(NETWORK_GATEWAY) \
		--ip-range $(NETWORK_IP_RANGE) \
		$(NETWORK_NAME) 2>/dev/null \
	&& echo "$(GREEN)$(BOLD)✓$(RESET) Network $(NETWORK_NAME) created." \
	|| echo "Network $(NETWORK_NAME) already exists — skipping."

## Generate TLS certificates
create-certs:
	$(call require_script,$(SCRIPTS)/openssl-certificates-generator.sh)
	@$(SCRIPTS)/openssl-certificates-generator.sh
	$(OK) "Certificates generated in $(CA_PATH)."

# ---------------------------------------------------------------------------
# Deployment
# ---------------------------------------------------------------------------

## Generate missing data-service secrets (idempotent, never overwrites)
secrets-init:
	@bash $(SCRIPTS)/gen-service-secrets.sh .env

## The feeder's token, and the key that encrypts the passwords saved on the Settings page (never overwrites)
feeder-keys:
	@if [ -f .env ]; then bash $(SCRIPTS)/gen-service-secrets.sh .env; \
		if ! grep -qE '^VAULT_ADDR=.+' .env; then bash $(SCRIPTS)/new-env.sh --keys .env; fi; fi

## Check every data service rejects anonymous access and accepts the credential
db-auth-check:
	@bash $(SCRIPTS)/db-auth-check.sh

network-check:
	@bash $(SCRIPTS)/network-check.sh

## One-time upgrade of an existing deployment (~2 min maintenance window)
db-auth-migrate:
	@bash $(SCRIPTS)/db-auth-migrate.sh
	$(OK) "Data services now require authentication."

## Zero-downtime rolling deploy (recommended)
deploy: feeder-keys check-secrets
	$(call require_script,$(SCRIPTS)/deploy.sh)
	@$(SCRIPTS)/deploy.sh
	$(OK) "Deploy complete."

## Alias — communicates intent more clearly in upgrade contexts
upgrade: deploy

## Start all services, apply migrations and load the default settings (no pull)
up: feeder-keys check-secrets
	@bash $(SCRIPTS)/check-profiles.sh .env
	$(call require_script,$(SCRIPTS)/check-mounts.sh)
	$(call require_script,$(SCRIPTS)/check-network.sh)
	$(call require_script,$(SCRIPTS)/replace-tls.sh)
	@$(SCRIPTS)/check-mounts.sh
	@$(SCRIPTS)/check-network.sh
	@$(SCRIPTS)/replace-tls.sh
	@echo "Starting services…"
	@$(SCRIPTS)/gen-vault-tls.sh
	@$(COMPOSE) up -d vault --remove-orphans
	@if [ -n "$$VAULT_ADDR" ] || grep -qE '^VAULT_ADDR=.+' .env; then $(SCRIPTS)/unseal-vault.sh; fi
	@if $(COMPOSE) config --services | grep -x elasticsearch >/dev/null; then \
		$(COMPOSE) up -d elasticsearch && bash $(SCRIPTS)/es-security-bootstrap.sh; \
	fi
	@$(COMPOSE) up -d --remove-orphans
	@$(SCRIPTS)/health-wait.sh "$$($(COMPOSE) ps -q suspicious)" 300
	@$(COMPOSE) exec -T suspicious python3 manage.py migrate --no-input
	@$(COMPOSE) exec -T suspicious python3 manage.py seed_config --missing
	@$(COMPOSE) exec -T suspicious python3 manage.py import_logos
	@$(COMPOSE) exec -T suspicious python3 manage.py register_feeder_token
	@if [ -f "$(FEEDER_CONFIG)" ]; then $(COMPOSE) exec -T suspicious python3 manage.py import_feeder_config < "$(FEEDER_CONFIG)"; fi
	$(OK) "Services started."

## Unseal the Vault container: type the keys at the hidden prompt (needs a
## terminal). Idempotent; no-op if already unsealed. Auto-run by `up` and
## `deploy`, where it leaves Vault sealed (with a message) if there is no
## terminal. A legacy vault/unseal.keys file is still honoured.
unseal:
	$(call require_script,$(SCRIPTS)/unseal-vault.sh)
	@$(SCRIPTS)/unseal-vault.sh

## Stop all containers (volumes and data preserved)
down:
	@$(COMPOSE) down --remove-orphans
	$(OK) "Services stopped."

## Restart all services
restart:
	@$(COMPOSE) restart
	$(OK) "Services restarted."

## Force-recreate containers so freshly built images are picked up.
## Use after `make build` when `make up` would otherwise reuse the old
## containers. Pass `s=<service>` to redeploy a single service.
##
## Vault is intentionally NOT force-recreated in the all-services path: a
## recreated Vault boots sealed, and because the app gates on Vault-backed
## secrets the dependency-ordered startup would deadlock before anything could
## unseal it. So we bring Vault up and unseal it first, recreate everything
## else, then run unseal again as a backstop (covers s=vault and a Vault that
## was down). db_suspicious_replica is profile-gated and left to its own targets.
## gen-vault-tls.sh runs first, so Vault has its certificate when it starts; a
## Vault still on plain HTTP is recreated by unseal-vault.sh.
##
## Examples:
##   make redeploy             # all services (except Vault, kept up + unsealed)
##   make redeploy s=suspicious
redeploy: check-secrets
	$(call require_script,$(SCRIPTS)/gen-vault-tls.sh)
	$(call require_script,$(SCRIPTS)/unseal-vault.sh)
	@$(SCRIPTS)/gen-vault-tls.sh
	@if [ -n "$(s)" ]; then \
		echo "Force-recreating $(s)…"; \
		$(COMPOSE) up -d --force-recreate --no-deps $(s); \
	else \
		echo "Ensuring Vault is up and unsealed first…"; \
		$(COMPOSE) up -d vault; \
		$(SCRIPTS)/unseal-vault.sh; \
		echo "Force-recreating all services except Vault (kept up so it stays unsealed)…"; \
		$(COMPOSE) up -d --force-recreate --remove-orphans \
			$$($(COMPOSE) config --services | grep -vxE 'vault|db_suspicious_replica'); \
	fi
	@$(SCRIPTS)/unseal-vault.sh
	$(OK) "Redeploy complete."

## Build local images
build:
	@$(COMPOSE) build
	@$(SCRIPTS)/build-analyzers.sh
	$(OK) "Build complete."

## Pull remote images without restarting
pull:
	@$(COMPOSE) pull
	$(OK) "Images pulled."

# ---------------------------------------------------------------------------
# Django management
# ---------------------------------------------------------------------------

migrate:
	$(call require_script,$(SCRIPTS)/migrate.sh)
	@$(SCRIPTS)/migrate.sh
	$(OK) "Migrations applied."

seed-config:
	@$(COMPOSE) exec -T suspicious python3 manage.py seed_config
	@$(COMPOSE) exec -T suspicious python3 manage.py import_logos
	$(OK) "Runtime config seeded."

collectstatic:
	@$(COMPOSE) exec suspicious \
		python3 manage.py collectstatic --no-input --clear
	$(OK) "Static files collected."

createsuperuser:
	$(call require_script,$(SCRIPTS)/create-superuser.sh)
	@$(SCRIPTS)/create-superuser.sh

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

backup-db:
	$(call require_script,$(SCRIPTS)/backup-db.sh)
	@mkdir -p $(BACKUP_DIR)
	@$(SCRIPTS)/backup-db.sh $(BACKUP_FILE)
	$(OK) "Backup saved: $(BACKUP_FILE)"

restore-db:
	@test -n "$(f)" || (echo "Usage: make restore-db f=<dump.sql.gz>" && exit 1)
	@test -f "$(f)" || (echo "File not found: $(f)" && exit 1)
	@echo "$(BOLD)⚠  Restoring $(f) → $(MYSQL_DATABASE). Press Ctrl-C to abort.$(RESET)"
	@sleep 5
	@gunzip -c $(f) | $(COMPOSE) exec -T db_suspicious \
		mariadb \
		  --user=$(MYSQL_USER) \
		  --password=$(MYSQL_PASSWORD) \
		  $(MYSQL_DATABASE)
	$(OK) "Restore complete."

# ---------------------------------------------------------------------------
# Read replica (R6)
# ---------------------------------------------------------------------------

## Bootstrap the read replica from primary (one-time, run after `make up`).
## Requires REPL_PASSWORD in .env. Wipes any existing replica volume.
db-replica-init:
	@$(SCRIPTS)/init-replica.sh
	$(OK) "Replica initialized. Add database.replica block to settings.json to route reads."

## Start the replica (after init)
replica-up:
	@$(COMPOSE) --profile replica up -d db_suspicious_replica
	$(OK) "Replica started."

## Stop the replica
replica-down:
	@$(COMPOSE) --profile replica stop db_suspicious_replica
	$(OK) "Replica stopped."

## Show replication status (Slave_IO_Running, Seconds_Behind_Master, etc.)
replica-status:
	@$(COMPOSE) exec db_suspicious_replica mariadb \
		--user=root --password=$$(grep ^MYSQL_ROOT_PASSWORD .env | cut -d= -f2) \
		-e 'SHOW SLAVE STATUS\G'


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------

## Verify no placeholder secrets in .env
check-secrets:
	$(call require_script,$(SCRIPTS)/check-secrets.sh)
	@$(SCRIPTS)/check-secrets.sh .env

## Compare running image digests against registry
check-updates:
	$(call require_script,$(SCRIPTS)/check-updates.sh)
	@$(SCRIPTS)/check-updates.sh

## Follow logs — all services or one: make logs s=suspicious
logs:
	@$(COMPOSE) logs -f --tail=100 $(s)

## Show container health and status
status:
	@$(COMPOSE) ps -a

## Open a bash shell in the web container
shell:
	@$(COMPOSE) exec suspicious /bin/bash

## Open a MariaDB interactive shell
db-shell:
	@$(COMPOSE) exec db_suspicious \
		mariadb \
		  --user=$(MYSQL_USER) \
		  --password=$(MYSQL_PASSWORD) \
		  $(MYSQL_DATABASE)

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

clean:
	@$(COMPOSE) rm -f

prune:
	@echo "$(BOLD)⚠  Removing all unused Docker images and dangling volumes.$(RESET)"
	@echo "   Press Ctrl-C within 5 seconds to abort."
	@sleep 5
	@docker system prune -f
	@docker volume prune -f
	$(OK) "Prune complete."