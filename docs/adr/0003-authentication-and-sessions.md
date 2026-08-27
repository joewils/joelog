# ADR 0003: Use Central Authentication and Host-Scoped Sessions

- Status: Accepted
- Date: 2026-08-27

## Context

Users can belong to multiple organizations, and organizations can use unrelated custom hostnames. Cookies cannot be safely shared across customer-controlled domains.

## Decision

Authenticate on one stable platform hostname. Store Argon2id credentials, WebAuthn or TOTP factors, and opaque revocable server sessions in the control database. After authentication, exchange a short-lived, signed, single-use code to establish a separate host-only session on the requested custom hostname.

Use `Secure`, `HttpOnly`, `SameSite=Lax` cookies. Rotate sessions after login, MFA, and privilege changes. Revoke relevant sessions when credentials, membership, or role state changes. Authorization remains organization-specific and is enforced by domain services.

## Consequences

- Custom domains need a visible redirect through the platform authentication hostname.
- Every hostname has an independent cookie and CSRF boundary.
- The handoff endpoint requires replay protection, strict audience validation, and short expiry.
- Authentication availability depends on the stable platform hostname.