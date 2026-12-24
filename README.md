# JoeLog

JoeLog is a private, multi-tenant home for personal firearm collections shared among family and trusted friends. Built with Go and HTMX, it combines firearm records, provenance, attachments, audits, exports, and role-based sharing with electronic bound-book and unapproved Form 4473 workflows.

See [PLAN.md](PLAN.md) for the feature inventory, architecture, custom-domain design, security requirements, and delivery milestones.

> Persistence uses the shared-schema MariaDB design in
> [ADR 0001](docs/adr/0001-mariadb-tenant-isolation.md). Production remains
> blocked until the MariaDB backup and restore workflow and the external legal,
> security, accessibility, and recovery gates are complete.

## Prerequisites

- Go 1.25.13 or newer
- Node.js 20 or newer
- Docker with Compose support for development and tests

## Setup

```sh
make setup
make dev
```

Open <http://localhost:8080>. `make dev` starts a disposable MariaDB 11.8
container, applies the embedded schema, seeds `Test Organization`, and stops the
container when the server exits. The seed contains
seven rifles and six pistols, assigns the organization the Collector Plus plan,
grants `joe@joecode.com` development superuser access, and is safe to rerun with
`bin/joeffl-admin seed-development`. To use an existing MariaDB instance,
configure and export the `MARIADB_*` variables from [.env.example](.env.example),
then run `go run ./cmd/server`. Regulated tenant records use immutable
full-snapshot versions, with database triggers preventing historical changes
and organization-scoped chained audit events written in the same transaction.

### Launch the admin interface

The administration interface requires a verified account with MFA and an active
platform role. In development, `make dev` grants the seeded administrator that
role. Sign in at <http://localhost:8080/login>, open **Account security**, and
enroll an authenticator. Then open <http://localhost:8080/admin> and sign in
again with the password and current authentication code. The public and admin
interfaces intentionally use separate sessions.

Administration changes are disabled by default. To enable them for a disposable
development database, run:

```sh
ADMIN_MUTATIONS_ENABLED=true make dev
```

Use `localhost`, not `127.0.0.1`, because development host routing is derived
from `PUBLIC_BASE_URL`. The helper removes its database when the server exits,
including the MFA enrollment and platform grant. In development,
`ADMIN_BASE_URL` defaults to `PUBLIC_BASE_URL`.

Development displays email-verification and password-reset links in the browser
and uses confined local object storage. Outside development/test, configure
`PUBLIC_BASE_URL`, SMTP, stable and independent `MFA_ENCRYPTION_KEY` and
`FORM_4473_ENCRYPTION_KEY` values, and S3-compatible object storage; startup
rejects production configuration that lacks them. Generate each key with
`openssl rand -base64 32` and do not reuse one key for both purposes. SMTP
credentials are optional only when the relay does not require authentication.

Production requires MariaDB TLS with certificate-chain verification plus `OBJECT_STORAGE_DRIVER=s3`,
`S3_USE_TLS=true`, `S3_ENDPOINT`, credentials, and a private `S3_BUCKET` for
attachments. The bucket must exist at startup and support SSE-S3. Attachment
uploads accept MIME-verified PDF, JPEG, and PNG content up to 10 MB. JoeLog does
not malware-scan uploads. Files remain private, downloads recheck authorization
and SHA-256 integrity, and a bucket policy must deny public access and grant the
application only the required object operations.

MariaDB uses InnoDB, strict SQL mode, UTC, `READ COMMITTED`, and `utf8mb4_bin`.
Every tenant-owned relation is scoped by `organization_id`; the connection
manager verifies session settings and the embedded schema version at startup.

## Common commands

```sh
make assets        # Build Tailwind and copy HTMX locally
make test          # Run all Go tests against disposable MariaDB 11.8
make lint          # Run Go static analysis
make check         # Build assets, vet, and test
make geoip         # Download the GeoLite2 country database if missing
make build         # Build bin/joeffl and bin/joeffl-admin
make mariadb-spike # Verify tenant schema and transactions against MariaDB 11.8
make security      # Audit Node and Go dependencies
make accessibility # Build and run Chromium axe checks
```

The MariaDB migration is embedded from
`internal/platform/database/migrations/mariadb`. Development and test apply it
automatically. Production startup only verifies the schema; run
`bin/joeffl-admin migrate` under controlled deployment credentials before
starting a new release. Architecture decisions are recorded in `docs/adr`.

Identity flows include verified-email gating, Argon2id password reset with
session revocation, encrypted TOTP enrollment, one-time recovery codes, and
replay-resistant MFA login. Organization selection is stored in a host-only
cookie but resolved against authenticated membership before an
organization-bound store is created.

An opt-in headless MCP endpoint supports delegated collection reads and writes,
collaboration, private files, reports, audits, inspection, and separately gated
sensitive drafts. Human attestations remain on the website. See the
[MCP setup, tool reference, and release gates](docs/headless-mcp.md) before enabling it.
Client-specific [end-user connection guides](docs/mcp-clients/README.md) and the
[multi-client rollout plan](docs/mcp-client-connections-plan.md) distinguish
the existing Claude Desktop pilot from implemented, opt-in self-service onboarding
that still requires real-client acceptance testing. End-user help is embedded at
`/help/mcp`; Markdown guide edits require `go generate ./internal/web` and a CSS rebuild.

## Backup and recovery

JoeLog does not currently create or restore MariaDB backups. The only database
administration commands are:

```sh
bin/joeffl-admin migrate
bin/joeffl-admin verify-audit <organization-id>
```

Production requires NFSN-managed MariaDB backups plus an independently encrypted
logical export and a verified restore drill. Restore into a new database, check
the schema version and row counts, verify every tenant audit chain, and test the
application before switching traffic. See [DEPLOYMENT.md](DEPLOYMENT.md) for the
required workflow and current blocker.

## Compliance status

JoeLog is not currently an ATF-compliant electronic record system and must not be used as one. The built-in Form 4473 definition is explicitly versioned as an unapproved implementation draft. Milestone 6 software is implemented but remains blocked on independent legal/compliance approval and a dedicated security assessment. Milestone 2 remains blocked on review by a firearms-compliance specialist, and Milestone 4 remains blocked on independent security review, penetration testing, a production restore drill, and a WCAG 2.2 AA audit. Compliance claims also require current legal review and validated operational procedures described in the plan.

## License

JoeLog is licensed under the [O'Saasy License](LICENSE.md): MIT-style terms,
except that no one may offer it to third parties as a competing hosted or SaaS
product. Third-party components keep their own licenses; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The GeoLite2 database is not
part of this repository or this license.
