# Deploying JoeLog to NearlyFreeSpeech.NET

This runbook targets a supervised JoeLog daemon behind a NearlyFreeSpeech.NET
(NFSN) HTTP proxy, with NFSN MariaDB as the production database. NFSN member
sites currently run FreeBSD on 64-bit AMD hardware, so the application binaries
must target `freebsd/amd64`.

## Deployment status

[ADR 0001](docs/adr/0001-mariadb-tenant-isolation.md) replaces per-organization
SQLite files with one shared MariaDB schema. The server, admin CLI, schema, and
organization-bound repositories now use MariaDB. Development and test apply
migrations automatically; production startup only verifies the expected schema
version.

```sh
make test
```

The suite provisions MariaDB 11.8 and exercises application repositories,
composite tenant foreign keys, atomic writes, conflict detection, rollback,
tenant row locks, strict sessions, and web handlers.

Production deployment remains blocked until all of these are complete and
recorded:

1. Implement and verify an independent encrypted MariaDB logical backup and
   restore workflow. The application intentionally has no backup CLI yet.
2. Repeat the integration suite against a disposable NFSN MariaDB database using
   production connection security and resource limits.
3. Complete a production-like restore drill and reconcile schema version, row
   counts, tenant constraints, audit chains, and application behavior.
4. Complete the legal, security, penetration, and WCAG 2.2 AA gates in
   [PLAN.md](PLAN.md).

Do not retain SQLite as a production fallback or silently use rollback-journal
mode. That would create a second persistence architecture with different locking
and failure behavior.

## Headless MCP

The headless endpoint and its write/sensitive-form capabilities are independently
opt-in: `MCP_ENABLED`, `MCP_MUTATIONS_ENABLED`, and
`MCP_SENSITIVE_FORMS_ENABLED` all default to false, as does automatic registration
(`MCP_OAUTH_DCR_ENABLED`). Apply MariaDB migrations
`00006`-`00010` through controlled deployment before enabling MCP. Import an
existing OAuth/PKCE registration explicitly, preserve the canonical HTTPS Host through proxies,
and retain the persistent form/outbox encryption key. SMTP invitation delivery
runs as a lifecycle-managed retry worker; queued reports are processed explicitly
with `report_generate`.

Before serving a restored database, run
`bin/joeffl-admin revoke-mcp-grants --confirm "Restored database validation"`
against that environment to invalidate restored grants, credentials,
confirmations, transfer tickets and pending login-return records. Keep MCP disabled until the independent
security/legal gates, restore drill and target-client pilot pass. See
[MCP setup and operations](docs/headless-mcp.md) for scopes, limits, artifact
routes, worker behavior, revocation and rollback.

### Multi-client upgrade with an existing Claude connection

1. Review and validate the release, back up and verify restore, then stop the
   supervised daemon. Replace both binaries with the verified atomic-upload
   procedure below. Preserve the existing OAuth ID, name, callback and encryption
   keys; do not require users to reconnect.
2. With the controlled migration/administration identity and protected
   configuration loaded, run the **new** admin binary:

   ```sh
   /home/protected/joeffl-admin migrate
   /home/protected/joeffl-admin import-mcp-client --confirm "Preserve existing Claude registration"
   ```

   Latest schema is **10**, required even when MCP is disabled. Import is
   idempotent/audited and preserves all grant/token rows. A conflicting
   registration fails explicitly; startup verifies rather than overwriting it.
   Never start the old schema-9 binary after this migration.
3. Exit the administration-credential shell. Restart under runtime credentials
   with `MCP_OAUTH_DCR_ENABLED=false`, preserving the existing independent MCP,
   write and form flags. Verify health and an existing Claude read and refresh.
4. Enable `MCP_OAUTH_DCR_ENABLED=true` only for the controlled self-service pilot.
   Defaults are `MCP_OAUTH_DCR_MAX_CLIENTS=10000` and
   `MCP_OAUTH_DCR_GLOBAL_PER_MINUTE=120`; peers are separately limited to 30
   registration attempts/minute by actual TCP identity, not forwarded headers.
   Verify discovery advertises `/oauth/register`, then follow `/help/mcp`.
5. Test each real client through production TLS/proxy/GeoIP, expiry and two
   refresh cycles, independent revocation, then reviewed fixture-only writes.
   VS Code, ChatGPT, new Claude Desktop/web and consumer Gemini are not certified
   merely by deploying this code. Gemini refresh, required resource and public
   authentication-method compatibility remain launch gates. Unsupported secret
   methods fail; never weaken rotation, PKCE or audience checks to complete a demo.

For a DCR-only deployment leave all three legacy client environment values blank.
Disabling DCR later removes new registration/discovery only; persistent DCR
clients continue to work without an artificial static registration. To block a
specific client use `joeffl-admin disable-mcp-client '<id>' --confirm "<reason>"`;
Connected clients displays the ID. Use `cleanup-mcp-clients --confirm "<reason>"`
for bounded, audited cleanup of 30-day unused registrations without grant
history. See the [operator contract](docs/headless-mcp.md#registration-policy-and-operations).

### Deploy this release: homepage first, MCP separately

The homepage MCP section, templates, CSS, protocol implementation, and migrations
are embedded in the application binaries. Rebuild and deploy **both** binaries;
uploading the homepage template or stylesheet alone does not update the site.
The homepage promotion is visible even when the MCP endpoint is disabled and
explicitly describes a controlled rollout.

Recommended rollout:

1. **Validate and stage the release.** Review the complete source diff, including
   any other uncommitted changes, and use the build and update procedures below.
   Run the MariaDB-backed regression suite, accessibility checks, and MCP/
   delegation race tests. Do not treat successful compilation as a release gate.
   During implementation, the full suite exposed a collaboration downgrade-policy
   test disagreement and a disposable-database cleanup failure; reconcile the
   policy test and obtain a clean release-validation run before production.
2. **Deploy with all MCP flags off.** Set the following explicitly in the
   protected environment file, preserving the existing encryption keys:

   ```sh
   MCP_ENABLED=false
   MCP_MUTATIONS_ENABLED=false
   MCP_SENSITIVE_FORMS_ENABLED=false
   MCP_OAUTH_DCR_ENABLED=false
   ```

3. **Back up, stop, replace, and migrate.** Verify a recoverable pre-deploy
   backup, stop the supervised daemon, upload both new binaries and checksums,
   and verify them. Load the protected environment and run the new
   `/home/protected/joeffl-admin migrate` once with the migration identity, as
   described under **Apply the schema**. This release's latest Goose version is
   **10**: migrations `00006`-`00010` are required **even with MCP disabled**,
   because production startup requires the binary's exact schema version and
   existing account-security workflows now revoke delegated grants.
   Do not set `APP_ENV=development` to bypass controlled production migrations.
4. **Restart with runtime credentials.** Exit the migration-credential shell
   before restarting the daemon; its run script must load the protected runtime
   configuration, not the migration identity. Check health, sign-in, and existing
   collection workflows. Verify the homepage's MCP section and hero link:

   ```sh
   curl --fail --show-error --silent https://www.joelog.com/healthz
   curl --fail --show-error --silent https://www.joelog.com/ | grep -F 'Native MCP integration'
   ```

   Spot-check the section on desktop and mobile, its registration CTA, and
   `/mcp` remaining unavailable while disabled. No CDN asset upload is needed;
   purge an upstream homepage cache only if one is configured.
5. **Pilot read-only MCP later.** After the MCP release gates pass, register a
   compatible OAuth client and add the settings below to the protected
   environment. Use the actual public canonical origin and the client's exact
   callback URI; the callback shown is only a placeholder.

   ```sh
   MCP_ENABLED=true
   MCP_MUTATIONS_ENABLED=false
   MCP_SENSITIVE_FORMS_ENABLED=false
   MCP_OAUTH_CLIENT_ID='<registered-public-client-id>'
   MCP_OAUTH_CLIENT_NAME='JoeLog pilot client'
   MCP_OAUTH_REDIRECT_URI='https://client.example/oauth/callback'
   ```

   Run `joeffl-admin import-mcp-client --confirm "<pilot registration reason>"`
   with the administration identity before restarting. Then verify canonical-host metadata, OAuth/PKCE login and consent,
   tool discovery, collection-scoped reads, denied access to an unconsented
   collection, and immediate connection revocation. Test from the real remote
   client through NFSN's proxy and existing GeoIP policy, not only localhost.
   An unauthenticated `POST /mcp` should return `401` with protected-resource
   discovery information; cookies alone must not grant access.
6. **Enable writes only after the pilot.** Set `MCP_MUTATIONS_ENABLED=true`
   and restart after verifying confirmations, idempotent retries, stale-version
   rejection, private uploads/downloads, report processing, and invitation
   delivery/status. Confirm SMTP and the managed outbox worker are functional,
   preserve `FORM_4473_ENCRYPTION_KEY`, and accommodate the documented HTTP/body/
   timeout budgets. Leave `MCP_SENSITIVE_FORMS_ENABLED=false` unless its separate
   sensitive-data and legal gates are approved.

To disable the feature, set all four flags false and restart. This stops access
but does **not** revoke saved grants: if access must stay invalid after a later
re-enable, also run the new admin CLI's `revoke-mcp-grants --confirm "<reason>"`.
Keep traffic stopped during restore-time invalidation. Do not run Goose down
migrations as feature rollback: preserve receipts, audit history, retained
documents, and completed reports. Older binaries expecting schema version 5
will reject version 10; use a schema-compatible rollback build or the tested backup-to-new-database rollback procedure
below if a compatible code rollback is unavailable.

## Target architecture

```text
Internet
  -> NFSN TLS and HTTP proxy
  -> supervised JoeLog FreeBSD daemon
       -> NFSN MariaDB over an authenticated, verified connection
       -> private S3 attachment bucket
      -> NFSN backups and independent encrypted logical exports
       -> STARTTLS SMTP relay
```

MariaDB stores global control rows and all tenant-owned rows in one InnoDB
schema. Tenant isolation is enforced by organization-bound repositories plus
composite database keys. Do not create databases, tables, or table prefixes from
tenant input.

Run one application version at a time until migration and concurrency tests
explicitly approve another topology. MariaDB supports multiple application
connections; this restriction prevents mixed-version writes during the initial
cutover rather than compensating for database file locking.

## Runtime layout

Use the absolute paths shown for the specific NFSN site:

```text
/home/protected/
   joeffl              public application binary
   joeffl-admin        administration CLI binary
   SHA256SUMS          checksums for both binaries
   run-joeffl.sh       supervised daemon run script
   joeffl.env          secrets and runtime configuration
```

Keep binaries and secrets outside `public`. MariaDB data does not live in the
site filesystem.

## Build the FreeBSD applications

Build from a clean, tested checkout on a trusted workstation. Generate web
assets and download the GeoLite2 database before compilation because both are
embedded in the binary. The MariaDB driver supports pure-Go cross-compilation.

```sh
make check
make mariadb-spike
make geoip
mkdir -p dist
CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o dist/joeffl ./cmd/server
CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o dist/joeffl-admin ./cmd/admin
(cd dist && shasum -a 256 joeffl joeffl-admin > SHA256SUMS)
file dist/joeffl dist/joeffl-admin
```

Do not use the repository's macOS-specific external-linking flags for the
FreeBSD binaries. Record the source revision and migration version associated
with the build.

## Transfer the applications

Use the SSH hostname, login name, and port shown in the NFSN member interface.
The files to transfer are:

- `dist/joeffl`
- `dist/joeffl-admin`
- `dist/SHA256SUMS`

Templates, CSS, JavaScript, and GeoIP data are embedded in the binaries, so no
source directories or web assets need to be uploaded. Do not transfer
`joeffl.env`, credentials, encryption keys, development data, or local object
storage.

Never overwrite `/home/protected/joeffl` or `/home/protected/joeffl-admin`
directly. The kernel memory-maps a running executable from its file, so writing
over the live binary crashes the daemon with `SIGBUS` mid-request, and a
partially transferred or not-yet-executable file then blocks the supervisor's
automatic restart with `exec: /home/protected/joeffl: Permission denied`.
Always upload to temporary names, verify, set permissions, and atomically
rename into place; `mv` on the same filesystem leaves the old inode intact for
any still-running process.

From the repository root on the build machine, upload the files with `scp`
under temporary names:

```sh
scp -P 22 dist/joeffl joewils_joeffl@ssh.nyc1.nearlyfreespeech.net:/home/protected/joeffl.new
scp -P 22 dist/joeffl-admin joewils_joeffl@ssh.nyc1.nearlyfreespeech.net:/home/protected/joeffl-admin.new
scp -P 22 dist/SHA256SUMS joewils_joeffl@ssh.nyc1.nearlyfreespeech.net:/home/protected/SHA256SUMS.new
```

Or use interactive SFTP:

```text
sftp -P <ssh-port> <ssh-user>@<ssh-host>
sftp> cd /home/protected
sftp> put dist/joeffl joeffl.new
sftp> put dist/joeffl-admin joeffl-admin.new
sftp> put dist/SHA256SUMS SHA256SUMS.new
sftp> exit
```

Then connect with SSH, verify the transferred files, set permissions, and
atomically rename them into place:

```sh
ssh -p <ssh-port> <ssh-user>@<ssh-host>
cd /home/protected
awk '{sub(/joeffl-admin$/, "joeffl-admin.new"); sub(/joeffl$/, "joeffl.new"); print}' SHA256SUMS.new | shasum -a 256 --check
file joeffl.new joeffl-admin.new
chgrp web joeffl.new joeffl-admin.new
chmod 750 joeffl.new joeffl-admin.new
chmod 640 SHA256SUMS.new
mv joeffl.new joeffl
mv joeffl-admin.new joeffl-admin
mv SHA256SUMS.new SHA256SUMS
```

Both checksum lines must report `OK`, and `file` must identify both binaries as
FreeBSD x86-64 executables. The group must be `web` with mode `750`: the NFSN
daemon runs as the `web` identity, which otherwise cannot execute the binaries
and the supervisor fails with `exec: /home/protected/joeffl: Permission denied`.
If verification fails, upload all three files again;
do not edit `SHA256SUMS` on the server, and do not rename unverified files into
place.

For an update, stop the NFSN daemon, repeat the same transfer, verification,
`chmod`, and `mv` commands, and then start the daemon again. The atomic rename
protects the running process if the daemon is accidentally left running, but
stopping it first remains required so the restart picks up the new binary and
migrations in a controlled order.

## Provision MariaDB

Create a dedicated production database and application identity in the NFSN
member interface. Record the NFSN-provided hostname, port, database name,
username, password, CA or verification mechanism, connection limit, storage
limit, backup service, and restore procedure in the private operations record.

Use separate identities when NFSN permits them:

- The migration identity may create and alter the JoeLog schema. It is available
  only during controlled migrations.
- The runtime identity has only the DML privileges needed by the running server.
- A backup identity has only the privileges required for consistent logical
  exports and restore verification.

Require an authenticated encrypted connection and verify the certificate chain.
Use `verify-full` when the server certificate identifies its DNS hostname. NFSN's
MariaDB certificate has no DNS names, so use `verify-ca` there. Both modes reject
untrusted certificates; `verify-ca` omits only hostname verification.

Each pooled connection must establish and verify:

```sql
SET SESSION sql_mode =
  'STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION';
SET SESSION time_zone = '+00:00';
SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED;

SELECT @@SESSION.sql_mode,
       @@SESSION.time_zone,
       @@SESSION.tx_isolation;
```

Use `utf8mb4` and explicit collations. Store UUID keys with an ASCII binary
collation or an equivalent binary representation. Verify every production table
is InnoDB. Do not assume global defaults can be changed on managed hosting; the
connection layer must apply settings whenever a pooled connection is created.

## Apply the schema

The embedded migration at
`internal/platform/database/migrations/mariadb/00001_schema.sql` defines the
shared InnoDB schema. Add future changes as ordered Goose migrations and run
them in CI against MariaDB 11.8.

Migration review must reject:

- A tenant-owned table without a non-null `organization_id`.
- A tenant relationship whose foreign key omits `organization_id`.
- A repository query by object ID that omits its bound organization predicate.
- Trigger ports that weaken immutability, audit chaining, or lifecycle checks.
- SQLite syntax such as `STRICT`, `COLLATE NOCASE`, `GLOB`, partial indexes,
  `unixepoch`, `RAISE(ABORT)`, or SQLite `ON CONFLICT` clauses.

After provisioning the external services and creating `joeffl.env` as described
below, apply migrations once with the migration identity while the application
is stopped. The admin CLI reads process environment variables; it does not load
`joeffl.env` automatically.

```sh
set -a
. /home/protected/joeffl.env
set +a
/home/protected/joeffl-admin migrate
```

Do not run multiple migration processes concurrently. Record the before and
after Goose schema versions. Production application processes verify the
embedded version and never apply DDL.

If the first migration fails after creating tables, do not rerun it against the
partial schema. MariaDB implicitly commits DDL, so reset an empty deployment by
dropping and recreating the database with the NFSN database-owner account:

```sh
mysqladmin --host=<nfsn-database-host> --user=<database-owner> -p drop <database-name>
mysqladmin --host=<nfsn-database-host> --user=<database-owner> -p create <database-name>
mysql --host=<nfsn-database-host> --user=<database-owner> -p \
   --execute='ALTER DATABASE `<database-name>` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin'
```

Use the database-owner or a dedicated migration identity with `SELECT`,
`INSERT`, `UPDATE`, `DELETE`, `CREATE`, `ALTER`, `DROP`, `INDEX`, `REFERENCES`,
and `TRIGGER` privileges for `joeffl-admin migrate`. The runtime identity's DML
privileges are intentionally insufficient. Load `joeffl.env`, override
`MARIADB_USERNAME` and `MARIADB_PASSWORD` with the migration credentials, and
then rerun the migration. Never use this reset after production data exists.

For the first production deployment there is no data conversion. If test data
must be retained, build and verify an explicit export/import tool; do not copy
SQLite files or translate them with ad hoc shell substitutions.

## Provision external services

### S3-compatible storage

Create a private `S3_BUCKET` for attachments. It must block public access, use
TLS, and support SSE-S3 requests. The endpoint value is a host with an optional
port, such as `s3.example.net`; it must not include `https://` or a path. Grant
only required object operations.

Provision the attachment bucket with least privilege:

1. Create the bucket and block all public access (all four block-public-access
   settings enabled).
2. Set object ownership to bucket-owner-enforced so ACLs cannot grant access.
3. Enable default SSE-S3 encryption; JoeLog also requests SSE-S3 on every
   `PutObject`, so this is defense in depth rather than a substitute.
4. Attach a bucket policy that denies any request where
   `aws:SecureTransport` is `false`.
5. Create a dedicated runtime identity scoped to only this bucket, with
   `s3:ListBucket` on the bucket resource (used by the startup health check)
   and `s3:GetObject`, `s3:PutObject`, and `s3:DeleteObject` on the bucket's
   objects. Do not grant `s3:DeleteBucket`, `s3:PutBucketPolicy`, or any
   account-wide S3 permission.

JoeLog restricts uploads to MIME-verified PDF, JPEG, and PNG content up to 10 MB
and verifies SHA-256 integrity on download. It does not malware-scan uploads
because NFSN does not provide ClamAV utilities. Keep objects private and do not
represent stored files as antivirus-scanned.

Provision a second, independent private bucket (`joelog-db-backups`) for
encrypted logical database exports. Keep it entirely separate from the
attachment bucket:

- Use a different bucket name, and prefer a different AWS account or at least a
  distinct IAM identity with no relationship to the attachment runtime user.
  No identity is granted access to `joelog-db-backups` yet; it is provisioned
  ahead of the backup tooling described below.
- Do not grant the application access until backup tooling defines its
  least-privilege contract; only a separate backup identity may write to it.
- Enable versioning and Object Lock (compliance or governance mode, per the
  recovery policy) so a compromised or buggy backup job cannot silently
  overwrite or delete prior recovery points.
- Configure a lifecycle policy for retention and expiration consistent with
  the recovery policy, and restrict deletes to a break-glass identity that is
  not used for routine operations.

### SMTP

Use a submission relay that advertises and requires STARTTLS, normally on port
587. `SMTP_ADDRESS` is a `host:port` pair. JoeLog does not support implicit-TLS
SMTP on port 465. Credentials may be omitted only when the relay intentionally
accepts the NFSN source without authentication.

JoeLog uses Resend as its transactional relay:

1. Authenticate the sending domain in Resend (Domains -> Add Domain) and add
   the DKIM, SPF, and return-path DNS records it generates before relying on
   production sends.
2. Create an API key scoped to sending access only, not full account access.
3. Configure `smtp.resend.com:587` (STARTTLS, not the implicit-TLS port),
   username `resend`, and the API key as the password. `SMTP_FROM` must match
   the verified domain.

### Encryption keys

Generate two independent 32-byte keys on a trusted workstation:

```sh
openssl rand -base64 32
openssl rand -base64 32
```

Store them as `MFA_ENCRYPTION_KEY` and `FORM_4473_ENCRYPTION_KEY`. Preserve both
in an access-controlled secret manager and the disaster-recovery material. Do
not reuse or rotate a key without an application-level migration plan.

## Configure the applications

The NFSN daemon runs as `web`. That identity must be able to read and execute
the application binary and read the environment file. Do not make secrets
world-readable to solve a permissions error.

Create `/home/protected/joeffl.env` as a POSIX shell file and restrict its
permissions. Configure the validated MariaDB connection contract directly:

```sh
umask 027
test -e /home/protected/joeffl.env || \
   install -m 640 -g web /dev/null /home/protected/joeffl.env
chgrp web /home/protected/joeffl.env
chmod 640 /home/protected/joeffl.env
```

Edit this file only through the protected shell. Do not place it in `dist`, copy
it through a public directory, or commit it to source control. Group `web` with
mode `640` lets the daemon identity source the file while denying all other
users; never use `644` or other world-readable modes for secrets.
Populate it with:

```sh
APP_ENV=production
HTTP_ADDRESS=127.0.0.1:<proxy-port>
PUBLIC_BASE_URL=https://www.joelog.com
ADMIN_BASE_URL=https://admin.logs.example.com
ADMIN_MUTATIONS_ENABLED=false

MCP_ENABLED=false
MCP_MUTATIONS_ENABLED=false
MCP_SENSITIVE_FORMS_ENABLED=false
MCP_OAUTH_DCR_ENABLED=false
MCP_OAUTH_DCR_MAX_CLIENTS=10000
MCP_OAUTH_DCR_GLOBAL_PER_MINUTE=120
# Add the registered OAuth client settings only for an approved MCP pilot.

MARIADB_ADDRESS=<nfsn-database-host>:<port>
MARIADB_DATABASE=<database-name>
MARIADB_USERNAME=<runtime-user>
MARIADB_PASSWORD='<database-password>'
MARIADB_TLS_MODE=verify-ca
MARIADB_TLS_CA_FILE=
MARIADB_TLS_SERVER_NAME=
MARIADB_CONNECT_TIMEOUT=5s
MARIADB_READ_TIMEOUT=15s
MARIADB_WRITE_TIMEOUT=15s
MARIADB_MAX_OPEN_CONNECTIONS=8
MARIADB_MAX_IDLE_CONNECTIONS=4
MARIADB_CONNECTION_MAX_LIFETIME=30m

OBJECT_STORAGE_DRIVER=s3
S3_ENDPOINT=s3.us-east-1.amazonaws.com
S3_BUCKET=joelog-attachments
S3_ACCESS_KEY='<access-key>'
S3_SECRET_KEY='<secret-key>'
S3_USE_TLS=true

COOKIE_SECURE=true
MFA_ENCRYPTION_KEY='<first-base64-key>'
FORM_4473_ENCRYPTION_KEY='<second-base64-key>'
EXPOSE_DEVELOPMENT_TOKENS=false

SMTP_ADDRESS=smtp.resend.com:587
SMTP_USERNAME=resend
SMTP_PASSWORD='<resend-api-key>'
SMTP_FROM='JoeLog <noreply@joelog.com>'

GEOIP_BLOCKING_ENABLED=true
GEOIP_ALLOWED_COUNTRIES=US
GEOIP_TRUSTED_PROXIES=127.0.0.0/8,::1/128
GEOIP_FAIL_OPEN=true
```

Leave `MARIADB_TLS_CA_FILE` empty when the MariaDB certificate chains to a CA in
the FreeBSD system trust store. If NFSN provides a private CA certificate,
upload it outside `public` and set this value to its absolute path. In
`verify-ca` mode, `MARIADB_TLS_SERVER_NAME` is unused.

Choose an unused NFSN proxy port from 1024 through 65535. `PUBLIC_BASE_URL` must
be the canonical HTTPS origin without a query string or fragment.

`ADMIN_BASE_URL` is optional and keeps the administration interface disabled
when omitted. When enabled outside development and test, it must be a dedicated
HTTPS hostname different from `PUBLIC_BASE_URL`. Configure that hostname and
its TLS proxy to the same supervised daemon. Host routing sends the dedicated
hostname only to the administration handler, while public hosts cannot reach
`/admin`.

Keep `ADMIN_MUTATIONS_ENABLED=false` for the initial read-only deployment. Set
it to `true` only after the read-only interface, audit stream, operator access,
and production-like restore have been reviewed. Restart the daemon after
changing either administration setting.

## Country blocking (GeoIP)

The daemon rejects requests whose client IP resolves outside
`GEOIP_ALLOWED_COUNTRIES` (default `US`) using an embedded MaxMind
GeoLite2-Country database. Because the daemon binds to loopback behind the NFSN
proxy, `GEOIP_TRUSTED_PROXIES` must list the proxy peer so the guard reads the
forwarded client address instead of the loopback hop; only forwarded headers
from a trusted peer are honored. Verify the proxy's forwarded header behavior
with log-only observation before enforcing. `GEOIP_FAIL_OPEN=true` keeps the
service available if the embedded database fails to load.

The database is embedded at build time but is not committed: it is MaxMind
GeoLite Data under the GeoLite EULA and CC BY-SA 4.0, not JoeLog's O'Saasy
license. `make geoip` downloads it when missing. A binary built without it logs
`geoip database was not embedded` at startup and, with `GEOIP_FAIL_OPEN=true`,
serves without country blocking. MaxMind requires replacing old databases within
30 days of a new release, so refresh at least monthly on a trusted workstation,
then rebuild and redeploy:

```sh
sh scripts/update-geoip.sh
```

Record the printed SHA-256 checksum with the build. Keep the MaxMind attribution
on the public technology page.

Before granting platform access, the operator must create a normal JoeLog
account, verify its email address, and enable MFA. Bootstrap at least two named
operators from the protected shell using exact emails or UUIDs:

```sh
set -a
. /home/protected/joeffl.env
set +a
/home/protected/joeffl-admin \
   grant-superuser first.operator@example.com --confirm 'Initial production operator'
/home/protected/joeffl-admin \
   grant-superuser second.operator@example.com --confirm 'Secondary production operator'
/home/protected/joeffl-admin list-superusers
/home/protected/joeffl-admin verify-platform-audit
```

Privilege changes are CLI-only, require `--confirm` and a bounded reason, revoke
active admin sessions when access is removed, and are recorded in the global
hash-chained platform audit. The CLI refuses to revoke the last active super
user. Use `revoke-superuser` immediately during operator offboarding and verify
the platform audit afterward.

Plans belong to user accounts and apply to every collection the user owns.
Operators assign or adjust a plan from the administration console user page, or
from the protected shell:

```sh
/home/protected/joeffl-admin \
   set-user-plan owner@example.com collector_plus --confirm 'Annual plan purchase'
```

Create `/home/protected/run-joeffl.sh`:

```sh
#!/bin/sh
set -eu
set -a
. /home/protected/joeffl.env
set +a
exec /home/protected/joeffl
```

Set group `web` with mode `750` (`chgrp web run-joeffl.sh && chmod 750
run-joeffl.sh`) so the daemon identity can execute it. The final `exec` keeps
JoeLog in the foreground and delivers termination signals directly for graceful
shutdown.

## Demo site (optional)

A demo deployment seeds a Collector Plus owner with fictional "Personal" and
"Family" collections and shares both, as a hidden collaborator, with every
account registered afterward. Enable it only on a dedicated demo deployment:

```sh
DEMO_SITE_ENABLED=true
DEMO_OWNER_EMAIL=aubergine@joelog.com
DEMO_OWNER_PASSWORD='<long-random-password>'
```

After `migrate`, seed once from the protected shell:

```sh
/home/protected/joeffl-admin seed-demo
```

Reset the demo manually when needed:

```sh
/home/protected/joeffl-admin reset-demo
```

A reset builds fresh collections, moves shared members to them, and suspends
the previous pair. Immutable history is never deleted, so retired demo
collections accumulate as suspended organizations. Automatic resets on site
access are currently disabled.

## Configure NFSN

In the NFSN member interface:

1. Select a site type that supports arbitrary daemons and HTTP proxying.
2. On the Site Information page, add both `logs.example.com` and
   `admin.logs.example.com` as aliases. Configure DNS for both names. Do not
   redirect the admin alias to the public alias; JoeLog uses the original HTTP
   `Host` value to isolate the administration handler.
3. Enable Automatic TLS for the site if it is not already enabled, and wait for
   both aliases to show managed TLS before continuing.
4. In the **Daemons** box, add a daemon with an alphanumeric tag such as
   `joeffl`, command line `/home/protected/run-joeffl.sh`, and **Run
   Daemon As** set to `web`. The run script supplies its own working directory.
5. In the **Proxies** box, add an HTTP proxy with base path `/`, document root
   `/`, and target port equal to the port in `HTTP_ADDRESS`. The port must be
   between 1024 and 65535. This one proxy serves both aliases and must preserve
   their distinct `Host` values.
6. Redirect HTTP to HTTPS for both aliases. Add HSTS only after HTTPS and
   recovery access work; JoeLog does not currently emit HSTS itself.

Assets are embedded, so no application files need to be served from `public`.
Watch the daemon state and log on the Site Information page; NFSN normally
attempts to start a newly added daemon within about a minute.

Do not expose the daemon port directly or run JoeLog below a URL prefix.

## First start and verification

Production startup fails closed when MariaDB is unreachable, TLS identity
verification fails, session settings cannot be established, or the schema
version differs from the embedded migration. It also checks the attachment S3
bucket before listening. After startup, verify:

```sh
curl --fail --show-error --silent https://www.joelog.com/healthz
curl --head https://admin.logs.example.com/
curl --head https://admin.logs.example.com/admin/login
curl --head https://www.joelog.com/admin/login
```

The expected body is `ok`. Health must include a bounded MariaDB ping and trivial
query. The admin root must redirect to `/admin`, the admin hostname must serve
the operator login, and the public hostname must not serve that login. Sign in
through the admin hostname with each bootstrapped operator and verify that the
interface is read-only while `ADMIN_MUTATIONS_ENABLED=false`. Also create two
organizations and test cross-tenant isolation, concurrent regulated writes,
email, MFA, accepted and rejected uploads, private S3 objects, backup completion,
restart behavior, and audit-chain verification.

## Backups and restore drills

Use two independent mechanisms:

1. Enable and verify NFSN's MariaDB backup and restore capability.
2. Produce consistent logical exports, encrypt them, create an authenticated
   manifest with hashes and schema version, and replicate them to
   an independently administered private backup destination.

The MariaDB backup implementation is not complete. `joeffl-admin` intentionally
does not expose backup or restore commands. Do not approve production use until
the logical export, encryption, manifest verification, off-site replication,
and restore validation are automated and tested.

A logical export must use a consistent InnoDB snapshot and preserve triggers,
routines, events, and binary data. Never put a database password on a command
line or in a world-readable client file. Restore into a new database and verify
manifest hashes, schema version, row counts, tenant constraints, domain
invariants, and every audit chain before switching traffic.

Exercise and record recovery at least quarterly. The target is an RPO no greater
than one hour and an RTO within four hours.

## Deploy updates

For each update:

1. Run `make check`, `make mariadb-spike`, and `make accessibility`.
2. Build both FreeBSD binaries and generate `SHA256SUMS`.
3. Create and verify a pre-deploy MariaDB backup.
4. Stop the NFSN daemon.
5. Transfer the two binaries and `SHA256SUMS` under temporary names with the
   commands above.
6. Verify both checksums and binary formats, set permissions, and atomically
   rename the files into place on the NFSN host.
7. Apply migrations once with the migration identity and verify the schema.
8. Start the daemon and complete the health and smoke checks.
9. Verify the first post-deploy backup before completing the update.

Prefer expand-and-contract migrations so code can be rolled back without
restoring data. To restore an earlier application version, stop the daemon and
transfer the previously built binaries and matching `SHA256SUMS` using the same
commands. If those binaries cannot use the migrated schema, restore the
pre-deploy backup into a new database. Never reverse a regulated-data migration
with unreviewed ad hoc SQL.

## Operations checklist

Monitor daemon state, external health, MariaDB connections and latency, lock
waits and deadlocks, storage, slow queries, migration version, backup age and
restore verification, S3 errors, SMTP delivery, and TLS expiry.
Redact credentials, DSNs, personal data, and regulated content from logs.

Before production use, complete the legal, security, penetration,
accessibility, and restore-drill gates in `PLAN.md`. JoeLog and its built-in Form
4473 definition are not currently approved as an ATF-compliant electronic record
system; deployment does not change that status.

## References

- [ADR 0001: Isolate Tenant Data in a Shared MariaDB Schema](docs/adr/0001-mariadb-tenant-isolation.md)
- [NFSN: What kind of hardware and OS will my site run on?](https://faq.nearlyfreespeech.net/full/hardware)
- [NFSN: What is a run script?](https://faq.nearlyfreespeech.net/full/runscript)
- [NFSN: Set up a custom server process](https://faq.nearlyfreespeech.net/full/daemonprocesses)
- [NFSN: Configure multiple site aliases](https://faq.nearlyfreespeech.net/full/servername)
- [NFSN: Enable automatic TLS](https://faq.nearlyfreespeech.net/full/sslcertificates)
- [MariaDB InnoDB](https://mariadb.com/docs/server/server-usage/storage-engines/innodb)
- [MariaDB transaction isolation](https://mariadb.com/docs/server/reference/sql-statements/transactions/set-transaction)
- [MariaDB foreign keys](https://mariadb.com/docs/server/ha-and-performance/optimization-and-tuning/optimization-and-indexes/foreign-keys)