.PHONY: accessibility assets build check dev geoip lint mariadb-spike mariadb-test preview-capture security setup test

GEOIP_DB := internal/platform/geoip/data/GeoLite2-Country.mmdb
GO_LINK_FLAGS :=
CODE_SIGN := true

ifeq ($(shell uname -s),Darwin)
GO_LINK_FLAGS := -ldflags=-linkmode=external
CODE_SIGN := codesign --force --sign -
endif

setup:
	npm ci
	npm run build
	go mod download
	$(MAKE) geoip

assets:
	npm run build

geoip:
	test -f $(GEOIP_DB) || sh scripts/update-geoip.sh

build: assets geoip
	mkdir -p bin
	go build $(GO_LINK_FLAGS) -o bin/joeffl ./cmd/server
	go build $(GO_LINK_FLAGS) -o bin/joeffl-admin ./cmd/admin
	$(CODE_SIGN) bin/joeffl
	$(CODE_SIGN) bin/joeffl-admin

dev: assets
	sh scripts/mariadb-spike.sh -- sh scripts/dev.sh $(GO_LINK_FLAGS)

test:
	sh scripts/mariadb-spike.sh ./...

lint:
	go vet ./...

mariadb-spike:
	sh scripts/mariadb-spike.sh

mariadb-test:
	sh scripts/mariadb-spike.sh ./...

security:
	npm audit --audit-level=high
	govulncheck ./...

accessibility: build
	sh scripts/mariadb-spike.sh -- npm run test:a11y

preview-capture: build
	sh scripts/mariadb-spike.sh -- sh scripts/capture-preview-local.sh

check: assets lint test