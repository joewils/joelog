#!/bin/sh
set -eu

capture_dir=$(mktemp -d)
server_pid=""
cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    rm -rf "$capture_dir"
}
trap cleanup EXIT INT TERM

port=$(node -e 'const server = require("node:net").createServer(); server.listen(0, "127.0.0.1", () => { console.log(server.address().port); server.close(); });')
export APP_ENV=test
export HTTP_ADDRESS="127.0.0.1:$port"
export PUBLIC_BASE_URL="http://localhost:$port"
export PREVIEW_BASE_URL="$PUBLIC_BASE_URL"
export OBJECT_STORAGE_DIR="$capture_dir/objects"
export DEMO_SITE_ENABLED=true
export DEMO_OWNER_EMAIL=aubergine@joelog.com
export DEMO_OWNER_PASSWORD=$(openssl rand -hex 24)

./bin/joeffl-admin migrate
./bin/joeffl-admin seed-demo
./bin/joeffl &
server_pid=$!
node scripts/capture-preview.mjs