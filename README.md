# Identity Service

Go identity service with registration, login, profile lookup, and operational endpoints. When `IDENTITY_DATABASE_URL` is configured, registration and profile lookup use the service-owned PostgreSQL database. With the variable omitted, the service uses an in-memory adapter for isolated development.

## Requirements

- Go 1.27.5 (see `.tool-versions`)
- `make`, golangci-lint 2.16.0, govulncheck 1.10.0, and Gitleaks 8.30.1
- Docker for container builds
- dbmate 2.39.0 for schema migrations

Install Go 1.27.5 from the [official Go downloads](https://go.dev/dl/). Install `make` and Docker Desktop using your normal platform package manager. Install the pinned quality tools with:

```sh
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
go install golang.org/x/vuln/cmd/govulncheck@v1.10.0
go install github.com/zricethezav/gitleaks/v8@v8.30.1
go install github.com/amacneil/dbmate/v2@v2.39.0
```

Add `$(go env GOPATH)/bin` to `PATH`, then check versions with `go version`, `golangci-lint version`, and `gitleaks version`. The repository pins the Go toolchain in `.tool-versions` and `go.mod`.

## Configure and run

```sh
cp .env.example .env
set -a && . ./.env && set +a
go run ./cmd/identity-service
```

The server listens on `HTTP_ADDR` (default `:8080`). Provide a P-256 private PEM in `JWT_PRIVATE_KEY` and a unique `JWT_KEY_ID`. Only the operator can set `DRIVER_USER_IDS` to comma-separated canonical UUIDs. All other users receive guest access. Restart after changes. The example PostgreSQL URL is local-only; use a secret manager for deployed credentials. `.env` is ignored by Git.

After starting the platform PostgreSQL profile, apply or inspect the owned schema from this repository with `make migrate` or `make migrate-status`. `IDENTITY_DATABASE_URL` can override the local-only default. See the platform [migration standard](https://github.com/project-symphony-suite/project-symphony/blob/main/docs/DATABASE_MIGRATIONS.md) for rollout rules; service migrations do not create their database.

## Endpoints

- `GET /health`: process health
- `GET /ready`: process and configured PostgreSQL readiness.
- `GET /metrics`: Prometheus text format
- `POST /v1/auth/register`: JSON `{ "email", "name", "password" }`; passwords require 12–128 characters
- `POST /v1/auth/login`: JSON `{ "email", "password" }`; returns a 15 minute ES256 access token and a refresh token
- `POST /v1/auth/refresh`: JSON `{ "refresh_token" }`; rotates the one-use refresh token and returns a new token pair
- `POST /v1/auth/logout`: JSON `{ "refresh_token" }`; revokes the refresh token
- `GET /v1/users/me`: requires `Authorization: Bearer <access-token>`

Request bodies are capped at 8 KiB, unknown JSON fields are rejected, passwords use Argon2id, and the service never logs request bodies or credentials. Password hashes are stored in `user_credentials`; duplicate email enforcement is backed by the database's unique index. Refresh tokens are random, expire after 30 days, and are stored only as SHA-256 hashes. Rotation and revocation use PostgreSQL transactions. Logout revokes the refresh token; an already issued access token remains valid until its 15 minute expiry.

## Quality commands

```sh
make fmt
make fmt-check
make lint
make typecheck
make test
make test-integration
make build
make scan
make check
make hooks
```

`make hooks` installs the repository's hooks. Do not bypass them with `--no-verify`.

`make test-integration` uses the local Identity database, inserts a uniquely named synthetic account, verifies duplicate registration and reads, then deletes the account.

## Container

```sh
docker build -t identity-service:local .
docker run --rm -p 8080:8080 -e HTTP_ADDR=:8080 -e JWT_KEY_ID -e JWT_PRIVATE_KEY identity-service:local
```

## Architecture boundaries

This is an independent service repository. The service owns its identity data and will use its own PostgreSQL database. Other services must use its API or events, never its tables. Provider integrations must go through service-owned ports and adapters; domain code must not import vendor SDKs.

Repository: <https://github.com/project-symphony-suite/identity-service>

## Pull request quality

The **Required quality** job runs on pull requests and merge queue updates. It starts a disposable PostgreSQL instance and applies the migrations with `make migrate migrate-status`. Reproduce the checks with that dependency running:

```sh
make check test-integration
gitleaks git --redact --no-banner .
make scan-image
```

Use a full Git checkout for history scanning. Docker pulls Trivy 0.69.3 automatically. Trivy caches its vulnerability database in the local Docker volume `symphony-trivy-db` and has a 15-minute timeout. The image scan rejects high and critical vulnerabilities, including those without a fix. A failed tool installation, unavailable database, or failed scan blocks the job.

## Runtime safety checks

Install NilAway with `go install go.uber.org/nilaway/cmd/nilaway@v0.0.0-20261223161700-00f5cfdb2c05`. Run `make check test-integration` for Staticcheck, context propagation, error handling, nil analysis, race and goroutine leak detection. Integration tests require 80% statement and instrumented line coverage. Go coverage profiles report statement blocks and do not measure branch coverage.

## Registration policy

Gateway and Identity trim surrounding Unicode whitespace from names and email
addresses. Names must contain 1–100 Unicode code points after trimming.
Passwords use 12–128 code points and are never trimmed or normalized. Login
retains support for existing shorter passwords.

Registration accepts ASCII dot-atom mailboxes with a dotted DNS domain.
The local part allows letters, digits and standard atom punctuation, with
single dots between atoms. It is limited to 64 characters. Each domain label
allows 1–63 letters, digits or interior hyphens. The full address is limited
to 254 characters. Identity lowercases the entire validated address for storage.
Quoted addresses, display names and internationalized mailbox text are unsupported.

## Signing key rotation

Publish the new public key and unique key ID alongside the old one in each verifier’s trusted JWKS before changing signers. During the switch, set `JWT_PREVIOUS_KEY_ID` and `JWT_PREVIOUS_PUBLIC_KEY` (P-256 public PEM) on Identity, and replace the active private key and ID. Identity signs only with the active key. Remove both previous settings and the old JWKS entry 15 minutes after the last old token was issued. Restart processes to reload configuration. Remove compromised keys immediately.
