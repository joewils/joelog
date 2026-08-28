#!/bin/sh
set -eu

go run "$@" ./cmd/admin seed-development
exec go run "$@" ./cmd/server