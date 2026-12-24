#!/bin/sh
# Download the GeoLite2-Country database from the P3TERX mirror.
#
# The database is embedded into the binary at build time (see
# internal/platform/geoip). `make geoip` runs this only when the file is
# missing; run it directly to refresh, then rebuild a release. Never commit the
# database: it is MaxMind GeoLite Data under the GeoLite EULA and CC BY-SA 4.0,
# not JoeLog's O'Saasy license. MaxMind's EULA requires replacing a database
# within 30 days of a newer release, so refresh at least monthly.
#
# Supply-chain note: this pulls from a third-party mirror, not MaxMind directly.
# The printed SHA-256 checksum should be recorded in the release notes.

set -eu

SOURCE_URL="https://raw.githubusercontent.com/P3TERX/GeoLite.mmdb/download/GeoLite2-Country.mmdb"
DEST="internal/platform/geoip/data/GeoLite2-Country.mmdb"

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "${script_dir}/.." && pwd)
cd "${repo_root}"

tmp_file=$(mktemp)
trap 'rm -f "${tmp_file}"' EXIT INT TERM

echo "Downloading ${SOURCE_URL}"
curl -fsSL -o "${tmp_file}" "${SOURCE_URL}"

# Reject an empty or obviously-wrong download before overwriting the good copy.
size=$(wc -c < "${tmp_file}" | tr -d ' ')
if [ "${size}" -lt 1000000 ]; then
	echo "Downloaded file is only ${size} bytes; refusing to overwrite ${DEST}" >&2
	exit 1
fi

mkdir -p "$(dirname -- "${DEST}")"
mv "${tmp_file}" "${DEST}"
trap - EXIT INT TERM

if command -v shasum >/dev/null 2>&1; then
	checksum=$(shasum -a 256 "${DEST}" | awk '{print $1}')
elif command -v sha256sum >/dev/null 2>&1; then
	checksum=$(sha256sum "${DEST}" | awk '{print $1}')
else
	checksum="(no sha256 tool found)"
fi

echo "Updated ${DEST} (${size} bytes)"
echo "SHA-256: ${checksum}"
echo "Rebuild a release to embed the refreshed database. Do not commit it."
