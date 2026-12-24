# Third-party notices

JoeLog's own source is licensed under the [O'Saasy License](LICENSE.md). The
components below keep their own licenses, which O'Saasy doesn't replace. Keep
this file with any copy or binary distribution of JoeLog. Full license texts are
in each module's source, for example `$(go env GOMODCACHE)/<module>@<version>/LICENSE`.

## Data (not in this repository)

| Component | License | Notes |
| --- | --- | --- |
| MaxMind GeoLite2-Country database | [GeoLite EULA](https://www.maxmind.com/en/geolite/eula) and [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) | Downloaded at build time by `make geoip` and embedded in the server binary. Not covered by O'Saasy and must not be committed or redistributed apart from the binary. |

This product includes GeoLite Data created by MaxMind, available from
<https://www.maxmind.com>.

## Browser assets

| Component | License | Notes |
| --- | --- | --- |
| [htmx](https://htmx.org) (`internal/web/static/js/htmx.min.js`) | 0BSD | Copied from `node_modules/htmx.org`. |
| [Tailwind CSS](https://tailwindcss.com) (`internal/web/static/css/app.css`) | MIT | Keep the `/*! tailwindcss ... MIT License */` banner. |

Build-only npm tools (Tailwind CLI, Playwright, axe-core) aren't shipped.

## Go modules linked into `joeffl` and `joeffl-admin`

The Go standard library is BSD-3-Clause.

| Module | Version | License |
| --- | --- | --- |
| filippo.io/edwards25519 | v1.1.0 | BSD-3-Clause |
| github.com/boombuler/barcode | v1.0.1 | MIT |
| github.com/dustin/go-humanize | v1.0.1 | MIT |
| github.com/go-ini/ini | v1.67.0 | Apache-2.0 |
| github.com/go-oauth2/oauth2/v4 | v4.6.0 | MIT |
| github.com/go-sql-driver/mysql | v1.8.1 | MPL-2.0 |
| github.com/goccy/go-json | v0.10.4 | MIT |
| github.com/golang-jwt/jwt/v5 | v5.3.1 | MIT |
| github.com/google/jsonschema-go | v0.4.3 | MIT |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause |
| github.com/klauspost/compress | v1.17.11 | Apache-2.0 |
| github.com/mfridman/interpolate | v0.0.2 | MIT |
| github.com/minio/md5-simd | v1.1.2 | Apache-2.0 |
| github.com/minio/minio-go/v7 | v7.0.85 | Apache-2.0 |
| github.com/modelcontextprotocol/go-sdk | v1.8.0 | Apache-2.0 (earlier contributions MIT) |
| github.com/oschwald/maxminddb-golang | v1.13.1 | ISC |
| github.com/phpdave11/gofpdf | v1.4.2 | MIT |
| github.com/pquerna/otp | v1.4.0 | Apache-2.0 |
| github.com/pressly/goose/v3 | v3.23.1 | MIT |
| github.com/rs/xid | v1.6.0 | MIT |
| github.com/segmentio/asm | v1.2.0 | MIT |
| github.com/segmentio/encoding | v0.5.4 | MIT |
| github.com/sethvargo/go-retry | v0.3.0 | Apache-2.0 |
| github.com/yosida95/uritemplate/v3 | v3.0.2 | BSD-3-Clause |
| go.uber.org/multierr | v1.11.0 | MIT |
| golang.org/x/crypto | v0.51.0 | BSD-3-Clause |
| golang.org/x/net | v0.55.0 | BSD-3-Clause |
| golang.org/x/oauth2 | v0.35.0 | BSD-3-Clause |
| golang.org/x/sync | v0.20.0 | BSD-3-Clause |
| golang.org/x/sys | v0.45.0 | BSD-3-Clause |
| golang.org/x/text | v0.37.0 | BSD-3-Clause |
| golang.org/x/time | v0.15.0 | BSD-3-Clause |

### MPL-2.0 source availability

`github.com/go-sql-driver/mysql` is used unmodified. Its source is available at
<https://github.com/go-sql-driver/mysql/tree/v1.8.1>.

### Apache-2.0 NOTICE files

**github.com/minio/minio-go/v7**

```text
MinIO Cloud Storage, (C) 2014-2020 MinIO, Inc.

This product includes software developed at MinIO, Inc.
(https://min.io/).

The MinIO project contains unmodified/modified subcomponents too with
separate copyright notices and license terms. Your use of the source
code for these subcomponents is subject to the terms and conditions
of Apache License Version 2.0
```

**github.com/pquerna/otp**

```text
otp
Copyright (c) 2014, Paul Querna

This product includes software developed by
Paul Querna (http://paul.querna.org/).
```
