# ADR 0001: Isolate Tenant Data in SQLite Files

- Status: Accepted
- Date: 2026-08-27

## Context

JoeLog is multi-tenant and stores private firearm collection and regulated records. SQLite has no row-level security, and a shared database would make every query responsible for tenant filtering.

## Decision

Use one control database for users, organizations, memberships, invitations, custom domains, sessions, billing references, and the tenant registry. Store each organization's regulated data in a separate SQLite file selected through a registry-backed `TenantStore`.

Generate filenames only from canonical internal organization IDs. Bind each tenant file to its organization in `tenant_metadata`. Enable foreign keys, WAL, full synchronous durability, and a bounded busy timeout on every connection. Limit concurrent tenant handles and reject symlink or path traversal escapes.

Run one writable application primary with database files on local persistent storage. Do not place SQLite files on NFS or a generic shared filesystem.

## Consequences

- Tenant inventory isolation has a file boundary, while control-table queries still require organization predicates.
- Operations spanning control and tenant files are not atomic and need idempotency plus an outbox.
- Migrations, backups, integrity checks, and restores operate across many files.
- Multi-region writes require a later storage architecture change behind repository interfaces.