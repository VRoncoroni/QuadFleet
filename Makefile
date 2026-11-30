# QuadFleet developer tasks. Run `make help` for the list.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG     := github.com/vroncoroni/quadfleet
LDFLAGS := -s -w -X $(PKG)/internal/version.Version=$(VERSION) -X $(PKG)/internal/version.Commit=$(COMMIT) -X $(PKG)/internal/version.Date=$(DATE)
# Explicit package list: keeps web/node_modules out of the Go tool's way.
GO_PKGS := ./cmd/... ./internal/... ./web
GOOS    ?= linux
GOARCH  ?= $(shell go env GOARCH)
DIST    := dist/$(GOOS)-$(GOARCH)
IMAGE   ?= ghcr.io/vroncoroni/quadfleet-server

.PHONY: help all build test test-race e2e cover lint lint-go lint-web lint-sh fmt web-deps web-test vuln image demo clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

all: lint test e2e build ## Lint, test and build everything

build: ## Build both binaries into dist/<os>-<arch>
	@mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/ ./cmd/quadfleet-agent ./cmd/quadfleet-server

test: ## Run unit tests
	go test $(GO_PKGS)

test-race: ## Run unit tests with the race detector and coverage
	go test -race -covermode=atomic -coverprofile=coverage.out $(GO_PKGS)
	go tool cover -func=coverage.out | tail -1

e2e: ## Build the binaries and run the end-to-end scenario (fake systemd)
	go test -tags e2e -count=1 -v ./test/e2e/

lint: lint-go lint-web lint-sh ## Run every linter

lint-go: ## golangci-lint (gofmt, goimports, govet, staticcheck, gosec...)
	golangci-lint run ./...

lint-web: web-deps ## ESLint on the web UI
	cd web && npm run lint

lint-sh: ## shellcheck on the shell scripts
	shellcheck deploy/scripts/*.sh scripts/*.sh test/integration/*.sh internal/testutil/fakebin/*

fmt: ## Format Go code
	golangci-lint fmt ./...

web-deps:
	cd web && npm ci --no-audit --no-fund

web-test: web-deps ## Unit tests of the web UI helpers
	cd web && npm test

vuln: ## govulncheck
	go run golang.org/x/vuln/cmd/govulncheck@latest $(GO_PKGS)

image: ## Build the control-plane container image
	docker build -f Containerfile --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t $(IMAGE):$(VERSION) .

demo: ## Run a local demo (fake host) on http://127.0.0.1:8080
	./scripts/demo.sh

clean: ## Remove build outputs
	rm -rf dist coverage.out
