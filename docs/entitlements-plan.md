# JoeLog Organization Entitlements Plan

- Status: Approved for implementation
- Date: 2026-08-28
- Scope: Starter, Collector, and Collector Plus controls

## 1. Model

Subscription plan and membership role answer different questions:

- The organization plan determines which product capabilities and quotas are available to the collection.
- The membership role determines what an individual may do within those available capabilities.
- Effective permission requires both the plan entitlement and the role permission.

Plans belong to organizations, not individual memberships. Every organization starts on `starter` until billing activates another plan.

## 2. Feature Matrix

| Capability | Starter | Collector | Collector Plus |
| --- | ---: | ---: | ---: |
| Lifetime firearm records | 25 | Unlimited | Unlimited |
| CSV collection export | Yes | Yes | Yes |
| New document and media uploads | No | Up to 250 MB | Up to 10 GB |
| PDF collection reports | No | Yes | Yes |
| Collaboration | Owner only | Owner only | Full membership roles |
| User-facing audit history | No | No | Yes |
| Internal audit recording | Always | Always | Always |
| Existing records, exports, and downloads | Always | Always | Always |

The Starter limit is lifetime records. Every committed acquisition, clone, or import counts. Disposition does not restore capacity, and retained records cannot be deleted to recover capacity.

## 3. Enforcement

Server-side domain services are authoritative. Templates may hide unavailable actions and explain limits, but handlers and domain services must reject forged or stale requests.

- Inventory creation locks organization usage, checks the lifetime allowance, and increments the count in the same transaction as the firearm record.
- Document upload reserves storage before object transfer, then commits or releases the reservation without holding a database transaction open across a network call.
- Report generation checks plan capability by report kind and format.
- Collaboration checks Collector Plus before invitation creation or acceptance.
- Audit events continue on every plan; only comprehensive user-facing audit access is gated.

## 4. Downgrades and Payment Failure

Plan loss must never destroy or conceal customer records needed for ownership, disposition, recovery, or export.

- Existing firearm records remain readable, editable, correctable, disposable, and exportable.
- Existing documents remain listable and downloadable, even above the new quota.
- New records and uploads are blocked while the effective plan lacks capacity.
- Existing non-owner memberships remain stored. Their collection access is suspended while the plan lacks collaboration and restored when Collector Plus returns.
- Owners retain team management, export, and billing access.
- Downgrades take effect at the end of the paid period after any documented grace period.

## 5. Persistence and Reconciliation

Add organization-scoped subscription and usage records. Usage includes a monotonic lifetime firearm count plus committed and reserved document bytes. Backfill usage from existing tenant data and provide reconciliation checks so counters cannot silently drift.

Billing webhooks will eventually update subscription lifecycle state idempotently. Feature checks consume the effective plan calculated by the entitlement domain rather than trusting provider payloads directly.

## 6. Validation

- Test every relevant role and plan combination.
- Prove concurrent Starter acquisitions cannot exceed 25 lifetime records.
- Prove concurrent uploads cannot exceed storage quota.
- Verify downgrade preserves records, downloads, exports, and owner access.
- Verify collaboration suspension and restoration.
- Verify cross-tenant plan and usage isolation.
- Reconcile usage counters against immutable firearm records and retained object metadata.

Regulated FFL functionality and C&R pricing remain outside these three personal plans until the existing legal and compliance gates are complete.