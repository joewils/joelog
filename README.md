# JoeFFL

JoeFFL is an early Go and HTMX foundation for a multi-tenant firearm inventory and electronic bound-book application. The current UI uses demonstration data; regulated record workflows are planned but not implemented.

See [PLAN.md](PLAN.md) for the feature inventory, architecture, custom-domain design, security requirements, and delivery milestones.

## Prerequisites

- Go 1.22 or newer
- Node.js 20 or newer

## Setup

```sh
cp .env.example .env
make setup
make dev
```

Open <http://localhost:8080/app>. On startup, JoeFFL creates and migrates `var/data/control.sqlite`; organization database files are provisioned under `var/data/tenants/` as organizations are created. The demonstration dashboard does not read tenant inventory yet.

Development displays email-verification and password-reset links in the browser. Outside development/test, configure `PUBLIC_BASE_URL`, `SMTP_ADDRESS`, `SMTP_FROM`, and a stable `MFA_ENCRYPTION_KEY`; startup rejects production configuration that lacks them. Generate the MFA key with `openssl rand -base64 32`. SMTP credentials are optional only when the relay does not require authentication.

SQLite runs in WAL mode with foreign keys, full synchronous durability, a bounded busy timeout, and startup integrity checks. Keep `var/data` on local persistent storage rather than NFS or a generic shared volume.

## Common commands

```sh
make assets        # Build Tailwind and copy HTMX locally
make test          # Run all Go tests
make lint          # Run Go static analysis
make check         # Build assets, vet, and test
make build         # Build bin/joeffl
```

`make test` uses the external linker on macOS to work around a Mach-O issue in some Go 1.22 installations.

Control and tenant migrations are embedded from `internal/platform/database/migrations` and applied automatically. Architecture decisions are recorded in `docs/adr`.

Identity flows include verified-email gating, Argon2id password reset with session revocation, encrypted TOTP enrollment, one-time recovery codes, and replay-resistant MFA login. Organization selection is stored in a host-only cookie but resolved against the authenticated membership before a bound tenant database is opened.

## Compliance status

JoeFFL is not currently an ATF-compliant electronic record system and must not be used as one. Compliance claims require completed regulated workflows, current legal review, security assessment, retention controls, tested exports, and operational procedures described in the plan.