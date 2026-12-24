# GeoLite2 country database

`make geoip` (or `sh scripts/update-geoip.sh`) downloads
`GeoLite2-Country.mmdb` into this directory, and `go build` embeds it.

The database is MaxMind GeoLite Data, licensed under the
[GeoLite End User License Agreement](https://www.maxmind.com/en/geolite/eula)
and [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), not under
JoeLog's O'Saasy license. Don't commit it; `.gitignore` excludes `*.mmdb` here.

This product includes GeoLite Data created by MaxMind, available from
<https://www.maxmind.com>.
