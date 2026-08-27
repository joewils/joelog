# ADR 0002: Append Versions of Regulated Records

- Status: Accepted
- Date: 2026-08-27

## Context

Acquisition, disposition, and Form 4473 corrections must retain prior values, the actor, timestamp, and reason. Updating a row in place cannot provide a trustworthy history.

## Decision

Represent each correction as a new immutable record version. Keep a stable logical record ID and assign monotonically increasing version numbers inside one transaction. Finalized snapshots and signatures are immutable and content-hashed.

Write an audit event in the same tenant-database transaction as each domain change. Chain canonical audit payload hashes per organization so later alteration is detectable. Corrections require a reason and reference the superseded version.

## Consequences

- Current views select the latest valid version rather than a mutable source row.
- Storage grows with corrections, which is acceptable under forever-retention requirements.
- Imports, exports, and support tools must preserve version and audit relationships.
- Audit integrity still depends on protected keys, backups, access controls, and external monitoring.