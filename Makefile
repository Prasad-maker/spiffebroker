# Developer entry points; `make help` lists them. CI runs the same targets.
SHELL := bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

GO        ?= go
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X main.version=$(VERSION)
COMPOSE   ?= docker compose
BUF       ?= $(GO) run github.com/bufbuild/buf/cmd/buf@v1.75.0
# Extra flags for the load generator, e.g. SBLOAD="-scenario attest -concurrency 64"
SBLOAD    ?=

.PHONY: help
help: ## List the targets
	@awk 'BEGIN { FS = ":.*## " } /^##@/ { printf "\n%s\n", substr($$0, 5) } \
	  /^[a-z0-9-]+:.*## / { printf "  %-17s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

##@ Go

.PHONY: build
build: ## Build bin/spiffebroker, bin/sbctl, bin/devissuer and bin/sbload
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/spiffebroker ./cmd/spiffebroker
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/sbctl ./cmd/sbctl
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/devissuer ./cmd/devissuer
	$(GO) build -trimpath -o bin/sbload ./loadtest/sbload

.PHONY: test
test: ## Unit tests with the race detector
	$(GO) test -race -count=1 ./...

.PHONY: test-integration
test-integration: ## Unit and integration tests against a disposable PostgreSQL container
	db_env=$$(scripts/test-db.sh) && eval "$$db_env" && \
	  $(GO) test -race -p 1 -count=1 -tags integration ./...

.PHONY: lint
lint: ## go mod tidy check, go vet, golangci-lint, buf lint
	$(GO) mod tidy -diff
	$(GO) vet -tags integration ./...
	golangci-lint run ./...
	$(BUF) lint

.PHONY: proto
proto: ## Regenerate gen/ from proto/
	$(BUF) lint
	$(BUF) generate

.PHONY: proto-check
proto-check: proto ## Fail if gen/ is out of date with proto/
	git diff --exit-code -- gen/

.PHONY: bench
bench: ## Micro-benchmarks: JWT-SVID signing and validation, X.509-SVID issuance, an in-process exchange
	$(GO) test -run '^$$' -bench . -benchmem ./pkg/jwtsvid/ ./internal/keys/ ./internal/service/

.PHONY: check
check: lint test-integration ## Everything a pull request needs locally

.PHONY: clean
clean: ## Remove build output and the test database container
	rm -rf bin .demo
	scripts/test-db.sh --remove

##@ Local stack

.PHONY: docker
docker: ## Build the spiffebroker, devissuer and sbload images
	docker build --load --build-arg VERSION=$(VERSION) --target runtime -t spiffebroker:dev .
	docker build --load --build-arg VERSION=$(VERSION) --target devissuer -t spiffebroker-devissuer:dev .
	docker build --load --build-arg VERSION=$(VERSION) --target sbload -t spiffebroker-sbload:dev .

.PHONY: up
up: ## Start the compose stack (two broker replicas) and wait until it is healthy
	$(COMPOSE) up -d --build --wait

.PHONY: down
down: ## Stop the compose stack and delete its data
	$(COMPOSE) down -v

.PHONY: demo
demo: ## Walk the running stack through the product (scripts/demo.sh)
	scripts/demo.sh

.PHONY: loadtest
loadtest: ## Run the load generator against the running stack; set SBLOAD to choose the scenario
	$(COMPOSE) --profile loadtest run --rm --build --no-deps sbload $(SBLOAD)

.PHONY: benchmark
benchmark: ## Run every load scenario against the running stack (scripts/benchmark.sh)
	scripts/benchmark.sh

##@ Packaging

.PHONY: chart-check
chart-check: ## Lint, render and validate the Helm chart (helm, kubeconform, promtool or their images)
	scripts/chart-check.sh

.PHONY: kind-e2e
kind-e2e: ## Install the chart into a kind cluster and attest real pods (scripts/kind-e2e.sh)
	scripts/kind-e2e.sh
