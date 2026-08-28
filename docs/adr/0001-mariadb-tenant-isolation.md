# ADR 0001: Isolate Tenant Data in a Shared MariaDB Schema

- Status: Accepted
- Date: 2026-08-27

## Context

JoeLog is multi-tenant and stores private firearm collection and regulated
records. The original design isolated each organization's data in a separate
SQLite file using WAL mode. NearlyFreeSpeech.NET (NFSN), the selected production
host, provides persistent site storage over a network filesystem. SQLite does
not support WAL mode on a network filesystem, and rollback-journal mode would
still make correctness and availability depend on remote filesystem locking and
durability behavior.

NFSN provides a managed MariaDB service designed for concurrent access from
member sites. MariaDB does not provide PostgreSQL-style row-level security, and
NFSN-managed database provisioning is not suitable for creating a separate
database for every organization. Tenant isolation must therefore be explicit in
the relational schema and repository boundary.

## Decision

Use one NFSN-provisioned MariaDB database with InnoDB tables for control and
tenant data. Store all organizations in the same schema.

Every tenant-owned table must have a non-null `organization_id`. Its primary key
or a unique candidate key must begin with `organization_id`, and every
relationship between tenant-owned tables must use a composite foreign key that
includes `organization_id`. This makes a cross-tenant relationship invalid at
the database layer even when identifiers are otherwise valid.

Application code obtains an organization-bound repository after authenticating
the user and resolving an active membership. Tenant repositories do not accept
an organization ID per method. Every tenant query includes the bound
`organization_id`, including reads and deletes by globally unique object ID.
Raw database handles are not exposed to HTTP handlers.

Use these database and transaction rules:

- Use InnoDB, `utf8mb4`, strict SQL mode, and UTC session time.
- Use `READ COMMITTED` transaction isolation for application transactions.
- Keep transactions short and do not perform network calls while holding one.
- Lock mutable rows with `SELECT ... FOR UPDATE` when the invariant requires it.
- Retain optimistic `version` predicates for user-visible conflict detection.
- Treat deadlocks and lock wait timeouts as retryable only at an explicitly
  idempotent transaction boundary.
- Write regulated record versions, audit events, and their current projections
  in the same transaction.
- Use separate runtime and migration credentials. The runtime principal receives
  only the DML privileges required by the application.
- Require TLS for the application-to-MariaDB connection and verify the server
  certificate.

Do not create a table or table prefix per tenant. Do not construct table names
from tenant input. Globally shared control tables, such as users and
organizations, use ordinary primary keys; organization-owned control rows use
the same composite-key rules as regulated tenant data.

Replace SQLite file snapshots with verified MariaDB logical backups plus the
independent backup and recovery facilities offered by the database provider.
Restores go to a separate database and are verified before traffic is switched.

## Spike acceptance criteria

Before migrating production code, an executable spike against a disposable
MariaDB instance must prove that:

1. Composite foreign keys reject a relationship between two organizations.
2. A regulated event and its current projection commit atomically.
3. A stale optimistic version update affects zero rows and is reported as a
   conflict.
4. A failed transaction leaves neither its event nor projection update behind.
5. A row lock for one organization does not block an update for another
   organization.
6. The schema and checks run with the same SQL mode and transaction isolation
   intended for production.

The spike is evidence for this decision, not a second persistence implementation
or a compatibility layer that remains in production.

## Consequences

- MariaDB owns transaction concurrency, crash recovery, and storage durability;
  JoeLog no longer depends on NFS semantics for database correctness.
- Tenant data no longer has a file boundary. Composite keys, bound repositories,
  authorization, and cross-tenant tests become mandatory defense in depth.
- Operations that involve control and tenant-owned rows can now be atomic when
  they use one transaction.
- SQLite migrations, pragmas, custom functions, triggers, date expressions, and
  backup code must be replaced with MariaDB equivalents.
- Tests require a real MariaDB service; SQLite is not an acceptable behavioral
  substitute for transaction or schema tests.
- Database connection limits and query plans must be monitored within NFSN's
  MariaDB resource limits.

## Rejected alternatives

### SQLite WAL on NFSN site storage

Rejected because SQLite explicitly does not support WAL mode over a network
filesystem.

### SQLite rollback journal with a single application writer

Rejected for production because an application mutex does not establish remote
filesystem lock correctness, durable `fsync` ordering, or single-process
ownership across daemon replacement and administrative tools. It also makes
read availability sensitive to write transactions.

### One MariaDB database per organization

Rejected because managed database creation and credentials would become part of
tenant provisioning, migration, backup, and restore. This does not fit NFSN's
provisioning model and creates unbounded operational overhead.

### One set of tables per organization

Rejected because dynamic table names weaken query safety and make migrations,
reporting, and operations scale with tenant count.