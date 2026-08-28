#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repository_dir=$(dirname "$script_dir")
compose_file="$script_dir/mariadb-spike.compose.yml"
project_name="joeffl-mariadb-spike-$$"

compose() {
    docker compose --project-name "$project_name" --file "$compose_file" "$@"
}

cleanup() {
    compose down --volumes --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

compose up --detach --wait
published_address=$(compose port mariadb 3306)
published_port=${published_address##*:}

export MARIADB_SPIKE_DSN="root:joeffl-spike@tcp(127.0.0.1:${published_port})/joeffl_spike?charset=utf8mb4&collation=utf8mb4_bin&multiStatements=true&parseTime=true"
export MARIADB_TEST_DSN="$MARIADB_SPIKE_DSN"
export MARIADB_ADDRESS="127.0.0.1:${published_port}"
export MARIADB_DATABASE=joeffl_spike
export MARIADB_USERNAME=root
export MARIADB_PASSWORD=joeffl-spike
export MARIADB_TLS_MODE=disabled
cd "$repository_dir"
if [ "$#" -eq 0 ]; then
    set -- ./internal/platform/database/mariadbspike
fi
if [ "$1" = "--" ]; then
    shift
    "$@"
    exit
fi
if [ "$(uname -s)" = "Darwin" ]; then
    go test -count=1 -ldflags=-linkmode=external "$@"
else
    go test -count=1 "$@"
fi