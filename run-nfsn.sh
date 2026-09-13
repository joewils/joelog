#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$script_dir"

set -a
. "$script_dir/.env"
set +a

exec "$script_dir/bin/joeffl"