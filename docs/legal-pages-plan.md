# Legal, Security, and Technology Pages Plan

Status: Draft for owner review. Do not implement until this plan and the content decisions below are approved.

## Objective

Add four public, unauthenticated pages to JoeLog:

| Page | Canonical route | Navigation label |
| --- | --- | --- |
| Privacy Policy | `/privacy` | Privacy |
| Terms and Conditions | `/terms` | Terms & Conditions |
| Security and responsible disclosure | `/security` | Security |
| Technology overview | `/technology` | Technology |

Add links to all four pages in the footer of every customer-facing full HTML page. Keep HTMX fragments, downloads, static assets, health responses, and email bodies free of standalone footer markup.

The QR Potato pages supplied as references establish the desired direction: concise sections, direct language, concrete disclosures, and little legalistic filler. JoeLog copy should be original and more restrained because the application handles firearm records, locations, identity data, documents, and potentially regulated Form 4473 information. Humor or casual assurances must not weaken a legal, privacy, or security statement.

## Non-Goals

- Do not copy or closely paraphrase the reference pages.
- Do not publish controls, vendors, certifications, deployment details, or operational promises that are only planned.
- Do not claim JoeLog is an ATF-compliant electronic recordkeeping system.
- Do not introduce billing terms until billing behavior exists and has been reviewed.
- Do not add cookie banners or consent management unless the approved privacy analysis requires them.
- Do not change account registration, retention, deletion, or security behavior as part of the page work. Any such need becomes a separately approved implementation project.
- Do not add these links to the separate administration host without a specific decision about cross-host navigation and the canonical public origin.

## Current Application Findings

- Public routes and template parsing are owned by `internal/web/server.go`.
- Templates are embedded at build time from `internal/web/templates/*.html`.
- The only existing footer is in `internal/web/templates/welcome.html`.
- Most full-page templates are standalone HTML documents rather than children of one shared layout.
- `stats.html`, `documents.html`, and `form_4473_fields.html` are fragments and must not render a footer.
- The application already applies CSP, referrer policy, MIME-sniffing prevention, and frame-denial headers to public routes.
- Existing tests in `internal/web/server_test.go` use `httptest` and string assertions for public pages.
- `scripts/accessibility.mjs` is the existing Playwright and axe accessibility entry point.

## Claims Baseline

Page copy must distinguish implemented behavior, planned behavior, and policy decisions. The following baseline is a drafting constraint, not approved legal copy.

### Supported by the Current Application

- Account records include display name and email; passwords use Argon2id hashes.
- JoeLog stores firearm, contact, location, acquisition, disposition, document, collaboration, audit, and related account data.
- Form 4473 workflows can store especially sensitive identity information, including an optional Social Security number.
- Authentication uses opaque server-side sessions, revocation, CSRF protection, email verification, and optional TOTP MFA.
- Tenant access is organization-scoped and role-based; MariaDB constraints include organization identifiers on tenant relationships.
- Sensitive Form 4473 response payloads are application-encrypted.
- Documents use private S3-compatible object storage with server-side encryption requests and integrity verification.
- Browser cookies support sessions, organization selection, and CSRF protection.
- Application request logging records request metadata such as method, redacted path, status, duration, and request ID.
- The implemented client stack is server-rendered HTML, HTMX, and Tailwind CSS; the server is Go `net/http` with MariaDB.

### Do Not Claim Without New Evidence

- Universal encryption at rest for all inventory or personal data.
- Completed penetration testing, independent audit, security certification, or ATF approval.
- Automated encrypted backups, tested disaster recovery, or a guaranteed recovery objective.
- Malware scanning of uploaded files.
- A service-level, uptime, response-time, or vulnerability-remediation guarantee.
- Complete account erasure or immediate deletion of all data.
- Production deployment on NearlyFreeSpeech.NET; current documentation describes it as a target architecture.
- HSTS or public-login rate limiting unless those controls are implemented and verified before publication.
- No third parties: browser-loaded Google Fonts, hosting, database, storage, and mail services all require accurate treatment.

## Decisions Required Before Drafting Final Copy

The owner should answer these in writing. Legal counsel should approve items that establish contractual rights or regulatory obligations.

### Business and Contact

- Legal operator name, business address, and jurisdiction.
- Use `aubergine@joelog.com` for privacy, legal, support, technology, and security contact.
- Launch countries and states, intended customer type, and minimum user age.
- Whether the service is currently pre-release, beta, or generally available.

### Privacy and Data Lifecycle

- Exact production subprocessors, purposes, regions, and links to their policies.
- Infrastructure and proxy logging fields, retention periods, and access controls.
- Retention periods by category: accounts, personal collection records, regulated records, documents, audit history, mail records, and backups.
- Account closure, export, correction, and deletion behavior, including exceptions for immutable or legally retained records.
- Process for authenticating and answering privacy requests.
- Position on selling, sharing, advertising, analytics, legal demands, and breach notification.
- Whether Google-hosted fonts remain or become self-hosted before launch.

### Terms

- Eligibility and authority to submit firearm, contact, invitee, transferee, and regulated-record data.
- Acceptable-use restrictions and prohibited content or conduct.
- Suspension, termination, account export, and post-termination retention rules.
- Intellectual-property ownership and the license needed to process user-submitted content.
- Warranty disclaimer, liability cap, indemnity, governing law, and dispute process.
- How material changes are communicated.
- Whether registration needs versioned clickwrap assent. The current registration flow does not record a terms/privacy version or acceptance timestamp.
- Whether pricing, renewals, refunds, taxes, and cancellation are omitted until billing exists.

### Security Disclosure Program

- In-scope hosts and systems, and explicitly out-of-scope testing.
- Safe-harbor language approved by counsel.
- Prohibited actions, especially accessing firearm locations, records, documents, or other users' data.
- Acknowledgement, update, and remediation targets that operations can actually meet.
- Coordinated-disclosure expectations, reporter credit, and bounty status.
- Internal owner and escalation runbook for incoming vulnerability reports.

### Technology Disclosure

- Whether public copy names vendors, deployment region, exact versions, or only technology categories.
- Which architecture is live at publication and which items, if any, are clearly labeled planned.
- How much tenant-isolation, encryption, and deployment detail can be disclosed without increasing operational risk.

## Content Briefs

### Privacy Policy

Use a plain-language summary followed by specific disclosures. Proposed sections:

1. Scope and operator identity.
2. Information users provide: account, organization, firearm, contact, location, document, collaboration, and Form 4473 data.
3. Information collected automatically: cookies, request metadata, security events, and provider logs.
4. Why JoeLog processes each category.
5. How information is shared with invited members, inspectors, service providers, and legal authorities.
6. Storage, retention, immutable-record constraints, and backup treatment.
7. Security measures and their limits, without a universal encryption claim.
8. Access, correction, export, closure, and deletion request procedures.
9. Children's privacy, geographic scope, and applicable regional rights.
10. Policy changes, effective date, version, and contact.

The policy must explain that firearm locations and Form 4473 data are unusually sensitive. It must not imply that deleting an account necessarily erases regulated records, audit history, or retained backups.

### Terms and Conditions

Keep the tone direct and readable while preserving enforceable language. Proposed sections:

1. Operator identity, acceptance, eligibility, and effective date.
2. Account credentials, MFA, and responsibility for authorized users.
3. Permitted use and prohibited conduct.
4. Responsibility for submitted records, contacts, invitations, and legal authority to process them.
5. Firearm-law notice and the existing statement that JoeLog is not currently an ATF-compliant electronic recordkeeping system.
6. User content ownership and the limited service-operation license.
7. Service availability, maintenance, feature changes, and beta limitations where applicable.
8. Suspension, termination, export, and legally required retention.
9. Fees and cancellation only if supported by live billing behavior.
10. Warranty disclaimer, limitation of liability, indemnity, governing law, disputes, changes, and contact.

Counsel must decide whether publication requires versioned clickwrap assent during registration. If it does, that work must be planned and approved separately or added to implementation scope before the terms go live.

### Security and Responsible Disclosure

Present verified controls and a practical reporting process without turning the page into a guarantee. Proposed sections:

1. Security approach and the sensitivity of JoeLog data.
2. Implemented controls: password hashing, sessions, MFA, CSRF, tenant scoping, selected encryption, private objects, integrity checks, and browser security headers.
3. Honest limitations and current readiness status.
4. Reporting channel and the information a useful report should include.
5. In-scope vulnerability classes and systems.
6. Prohibited testing, including disruption, social engineering, broad automated scanning, and access to other users' data.
7. How reporters must handle accidentally encountered firearm, identity, or regulated-record data.
8. Response process, coordinated disclosure, safe harbor, credit, and bounty status after operational and legal approval.

Do not publish response-time or safe-harbor promises until the shared contact mailbox has an internal triage owner and escalation procedure.

### Technology Overview

Describe the system in accessible terms and label readiness accurately. Proposed sections:

1. Design principles: server-rendered interaction, tenant-bound access, append-oriented regulated records, and restrained client-side JavaScript.
2. Application core: Go, `net/http`, embedded HTML templates, and background/runtime boundaries.
3. Interface: HTMX and Tailwind CSS.
4. Data: MariaDB/InnoDB, organization-scoped relationships, versioning, and audit history.
5. Identity and security: Argon2id, opaque sessions, TOTP MFA, CSRF protection, and scoped encryption.
6. Documents and integrations: private S3-compatible storage and STARTTLS SMTP, naming vendors only after confirmation.
7. Testing and quality: Go tests, MariaDB integration tests, vulnerability checks, and accessibility checks.
8. Current limitations and production-readiness status, including the non-ATF-compliance notice where regulated workflows are discussed.

Avoid exact dependency versions unless there is a reliable process to keep the page synchronized with manifests.

## Technical Implementation Plan

Implementation begins only after owner approval of this plan and approval of final copy.

### 1. Establish Approved Content

- Resolve every required decision above.
- Draft original page copy from the approved facts and content briefs.
- Add an effective date and revision identifier to Privacy and Terms; add a last-reviewed date to Security and Technology.
- Trace each technical or operational assertion to current code, production configuration, or an approved policy owner.
- Obtain legal review for Privacy and Terms and security/operations review for Security and Technology.

### 2. Add Public Page Rendering

- Add a small static-page rendering helper in `internal/web/server.go` or the nearest existing handler abstraction so all four routes set consistent content type and error behavior.
- Register unauthenticated `GET` routes for `/privacy`, `/terms`, `/security`, and `/technology` before the root catch-all handler can return a 404.
- Add four page templates under `internal/web/templates/`, with shared public-page head, header, and footer definitions where that reduces duplication.
- Use semantic headings, a readable text measure, visible keyboard focus, and the existing JoeLog type and color system.
- Include a clear route back to the JoeLog home page. Do not use cards for the policy document body.
- Preserve the global security-header middleware for all four routes.

### 3. Introduce Shared Legal Footer Links

- Define one reusable footer or legal-link template containing all four canonical links.
- Preserve the welcome page's JoeLog identity and login call to action while adding the legal link group.
- Add the shared footer to every customer-facing full HTML document:
  - Welcome.
  - Login and registration.
  - Email verification, password reset, and MFA pages.
  - Invitation acceptance and organization setup.
  - Dashboard, inventory setup, inventory, record detail, contacts, locations, team, audits, audit detail, reports, inspection, Forms 4473 list, and Form 4473 detail.
  - The four new public pages.
- Keep the footer out of `stats.html`, `documents.html`, and `form_4473_fields.html`, because they render inside another document.
- Keep it out of health checks, static assets, downloads, generated reports, and email bodies.
- Treat the administration host as a separate follow-up decision. If links are later added there, derive absolute URLs from a validated public base URL rather than assuming the same host.
- Ensure short pages place the footer at the viewport bottom without overlaying content, and long application pages place it after the main workflow.

### 4. Add Automated Coverage

- Add a table-driven server test covering all four routes.
- For each route, assert `200`, UTF-8 HTML content type, unique document title, unique H1, date/version text, and all four footer links.
- Assert the pages are available anonymously and retain the standard security headers.
- Preserve and extend the unknown-path 404 test so the root route does not swallow arbitrary paths.
- Add a template contract test that renders every full-document template with suitable fixture data and confirms the four footer links occur once.
- Assert fragment responses do not contain a document shell or footer.
- Extend the welcome-page test to cover the legal links without removing its current content assertions.
- Add the four public routes to `scripts/accessibility.mjs` for automated axe checks.
- Add a link check for reciprocal footer navigation and canonical internal paths.

### 5. Validate Presentation and Behavior

- Run focused tests first: `go test ./internal/web -run 'Test(PublicPolicyPages|WelcomePage|.*Footer)' -count=1`.
- Run the full web package: `go test ./internal/web -count=1`.
- Run repository checks: `make check`.
- Run accessibility checks: `make accessibility`.
- Use Playwright at mobile and desktop widths to verify readable line length, heading hierarchy, focus treatment, footer placement, no overflow, and no overlap.
- Verify each footer link from public, authentication, authenticated application, invitation, and inspection contexts.

### 6. Publication Gate

- Legal approves the exact Privacy and Terms revisions and the assent approach.
- Security approves every control claim and the responsible-disclosure boundaries.
- Operations confirms production vendors, regions, logging, storage, TLS, retention, backup status, and monitoring and escalation ownership for `aubergine@joelog.com`.
- Product confirms page names, canonical routes, effective dates, and navigation labels.
- Release records the approved content revision and the source revision that implements it.

## Acceptance Criteria

- `/privacy`, `/terms`, `/security`, and `/technology` are public `GET` routes returning accessible HTML with unique titles and H1s.
- Page language is original, direct, professional, and consistent with JoeLog's existing regulated-record caution.
- No published claim exceeds verified implementation or approved production operations.
- Privacy identifies sensitive data categories, cookies, sharing, providers, retention, request rights, and regulated-record exceptions accurately.
- Terms preserve the non-ATF-compliance notice and make users responsible for lawful use and authority over submitted data.
- Security provides a monitored disclosure path and only the response commitments operations and counsel approved.
- Technology distinguishes live architecture from plans and does not expose unnecessary operational detail.
- Every customer-facing full HTML document includes exactly one footer with all four links.
- HTML fragments and non-HTML responses do not contain the footer.
- Existing application workflows and welcome-page content remain unchanged apart from footer integration.
- Focused tests, the full web test suite, repository checks, accessibility checks, and responsive browser review pass.

## Review Checkpoint

Approval of this document authorizes content discovery and drafting only if explicitly stated. Application code, routes, templates, footer changes, and publication remain paused until the owner separately approves implementation and the final page copy has passed the legal, security, and operations gates above.