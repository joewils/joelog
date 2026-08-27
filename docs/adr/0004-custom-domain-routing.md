# ADR 0004: Verify Custom Domains Before Routing

- Status: Accepted
- Date: 2026-08-27

## Context

Organizations can register a hostname and point a CNAME to JoeFFL. Routing an unverified or stale hostname risks tenant confusion and dangling-domain takeover.

## Decision

Accept hostnames rather than arbitrary URLs. Normalize and reserve each hostname globally in the control database, then issue a random tenant-specific CNAME target. Activate routing only after DNS ownership and edge-provider TLS provisioning both succeed.

Resolve the normalized request host to an organization before authentication and authorization. Trust forwarded host headers only from configured proxies. Periodically reverify DNS, fail closed for unknown or disabled hosts, and remove edge configuration before releasing a hostname.

Use a managed custom-hostname edge service in production. Local development uses `*.localhost` or explicit host entries.

## Consequences

- Domain activation is asynchronous and exposes explicit DNS and TLS states.
- Edge-provider state and the control database require reconciliation jobs.
- Removal needs a grace period and auditable teardown to prevent takeover.
- Authentication uses the host-scoped handoff defined in ADR 0003.