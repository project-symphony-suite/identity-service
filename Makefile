SHELL := /bin/sh
.PHONY: fmt fmt-check lint typecheck test test-integration build scan check hooks

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

fmt-check:
	@test -z "$$(gofmt -l $$(find . -name '*.go' -not -path './vendor/*'))" || { gofmt -l $$(find . -name '*.go' -not -path './vendor/*'); exit 1; }

lint:
	golangci-lint run --timeout=5m --build-tags=integration
	nilaway -tags=integration ./...

typecheck:
	go vet ./...
	go test -run '^$$' ./...

test:
	go test -race -cover ./...

test-integration:
	mkdir -p bin
	IDENTITY_DATABASE_URL="$${IDENTITY_DATABASE_URL:-postgres://identity:identity_local_only@127.0.0.1:5432/identity?sslmode=disable}" go test -tags=integration -race -count=1 -timeout=2m -coverprofile=bin/coverage.out ./...
	awk -f scripts/coverage.awk bin/coverage.out

build:
	mkdir -p bin
	go build -o bin/identity-service ./cmd/identity-service

scan:
	govulncheck ./...
	gitleaks dir . --no-banner

check: fmt-check lint typecheck test build scan

hooks:
	git config core.hooksPath .githooks

DBMATE ?= dbmate
IDENTITY_DATABASE_URL ?= postgres://identity:identity_local_only@localhost:5432/identity?sslmode=disable
export DATABASE_URL := $(IDENTITY_DATABASE_URL)
.PHONY: migrate migrate-status migrate-new
migrate: ## Apply pending Identity PostgreSQL migrations
	$(DBMATE) --migrations-dir db/migrations --no-dump-schema migrate
migrate-status: ## Show Identity migration status
	$(DBMATE) --migrations-dir db/migrations --no-dump-schema status
migrate-new: ## Create a migration (usage: make migrate-new name=add_example)
	@test -n "$(name)" || { echo 'usage: make migrate-new name=add_example'; exit 2; }
	$(DBMATE) --migrations-dir db/migrations new $(name)

.PHONY: scan-image
scan-image:
	docker build --tag identity-service:quality .
	@set -eu; archive=$$(mktemp); trap 'rm -f "$$archive"' EXIT; \
	  docker save identity-service:quality > "$$archive"; \
	  docker run --rm -v symphony-trivy-db:/root/.cache/trivy -v "$$archive:/image.tar:ro" aquasec/trivy:0.69.3 image --timeout 15m --input /image.tar --scanners vuln --severity HIGH,CRITICAL --exit-code 1
