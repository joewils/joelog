# JoeFFL

JoeFFL is an early Go and HTMX foundation for a multi-tenant firearm inventory and electronic bound-book application. The current UI uses demonstration data; regulated record workflows are planned but not implemented.

See [PLAN.md](PLAN.md) for the feature inventory, architecture, custom-domain design, security requirements, and delivery milestones.

## Prerequisites

- Go 1.22 or newer
- Node.js 20 or newer
- Docker with Compose for local PostgreSQL

## Setup

```sh
cp .env.example .env
make setup
make db-up
make migrate-up
make dev
```

Open <http://localhost:8080/app>. The database is prepared for upcoming tenant features, but the demonstration dashboard does not connect to it yet.

## Common commands

```sh
make assets        # Build Tailwind and copy HTMX locally
make test          # Run all Go tests
make check         # Build assets and run tests
make build         # Build bin/joeffl
make db-down       # Stop local PostgreSQL
make migrate-down  # Roll back one migration
```

`make test` uses the external linker on macOS to work around a Mach-O issue in some Go 1.22 installations.

## Compliance status

JoeFFL is not currently an ATF-compliant electronic record system and must not be used as one. Compliance claims require completed regulated workflows, current legal review, security assessment, retention controls, tested exports, and operational procedures described in the plan.