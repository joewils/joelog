# JoeFFL

JoeFFL is an early Go and HTMX multi-tenant firearm inventory and electronic bound-book application. The software includes license profiles, multiple books, contacts with FFL warnings, acquisitions, cloning, dispositions, immutable corrections, inventory search, retained firearm attachments, physical inventory audits, versioned bound-book exports, Code 128 labels, time-boxed read-only inspector access, and an unapproved electronic Form 4473 workflow.

See [PLAN.md](PLAN.md) for the feature inventory, architecture, custom-domain design, security requirements, and delivery milestones.

## Prerequisites

- Go 1.25.13 or newer
- Node.js 20 or newer

## Setup

```sh
cp .env.example .env
make setup
make dev
```

Open <http://localhost:8080/app>. On startup, JoeFFL creates and migrates `var/data/control.sqlite`; organization database files are provisioned under `var/data/tenants/` as organizations are created. Regulated tenant records are stored as immutable full-snapshot versions, with database triggers preventing historical updates or deletion and chained audit events written in the same transaction.

Development displays email-verification and password-reset links in the browser and uses confined local object storage plus a development-only malware scanner. Outside development/test, configure `PUBLIC_BASE_URL`, SMTP, stable and independent `MFA_ENCRYPTION_KEY` and `FORM_4473_ENCRYPTION_KEY` values, ClamAV, and S3-compatible object storage; startup rejects production configuration that lacks them. Generate each key with `openssl rand -base64 32` and do not reuse one key for both purposes. SMTP credentials are optional only when the relay does not require authentication.

Production requires `OBJECT_STORAGE_DRIVER=s3`, `S3_USE_TLS=true`, `S3_ENDPOINT`, credentials, a private `S3_BUCKET` for attachments, and a separate private `S3_BACKUP_BUCKET`. Both buckets must exist at startup and support SSE-S3. Attachment uploads accept only PDF, JPEG, and PNG content up to 10 MB and are published only after a clean ClamAV result. Use bucket policies that deny public access and grant the application only the required object operations.

SQLite runs in WAL mode with foreign keys, full synchronous durability, a bounded busy timeout, and startup integrity checks. Keep `var/data` on local persistent storage rather than NFS or a generic shared volume.

## Common commands

```sh
make assets        # Build Tailwind and copy HTMX locally
make test          # Run all Go tests
make lint          # Run Go static analysis
make check         # Build assets, vet, and test
make build         # Build bin/joeffl and bin/joeffl-admin
make security      # Audit Node and Go dependencies
make accessibility # Build and run Chromium axe checks
```

`make test` uses the external linker on macOS for compatibility with the local SQLite toolchain.

Control and tenant migrations are embedded from `internal/platform/database/migrations` and applied automatically. Architecture decisions are recorded in `docs/adr`.

Identity flows include verified-email gating, Argon2id password reset with session revocation, encrypted TOTP enrollment, one-time recovery codes, and replay-resistant MFA login. Organization selection is stored in a host-only cookie but resolved against the authenticated membership before a bound tenant database is opened.

## Backup and recovery

The server creates an online SQLite snapshot at startup and every `BACKUP_INTERVAL` (one hour by default). Each backup includes the control database, every active tenant database, and a hash manifest. Production replicates verified files to `S3_BACKUP_BUCKET` with server-side encryption before pruning local snapshots. Configure the bucket's lifecycle separately for the required remote retention; incomplete prefixes without `manifest.json` are not restorable backups.

```sh
bin/joeffl-admin backup
bin/joeffl-admin verify-backup var/backups/<backup-directory>
bin/joeffl-admin restore-backup var/backups/<backup-directory> var/restored-data
bin/joeffl-admin verify-audit <organization-id>
```

For remote recovery, download one complete `database-backups/<backup-directory>/` prefix while preserving its paths, verify it, and restore it to a new data directory. Never restore over live data. Start a separate instance against the restored directory, check `/healthz`, verify every tenant audit chain, and reconcile expected record counts before switching traffic. The default target is an RPO no greater than one backup interval and an RTO within four hours; exercise and record a production restore at least quarterly.

## Compliance status

JoeFFL is not currently an ATF-compliant electronic record system and must not be used as one. The built-in Form 4473 definition is explicitly versioned as an unapproved implementation draft. Milestone 6 software is implemented but remains blocked on independent legal/compliance approval and a dedicated security assessment. Milestone 2 remains blocked on review by a firearms-compliance specialist, and Milestone 4 remains blocked on independent security review, penetration testing, a production restore drill, and a WCAG 2.2 AA audit. Compliance claims also require current legal review and validated operational procedures described in the plan.