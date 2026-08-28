.PHONY: accessibility assets build check dev lint mariadb-spike mariadb-test security setup test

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

assets:
	npm run build

build: assets
	mkdir -p bin
	go build $(GO_LINK_FLAGS) -o bin/joeffl ./cmd/server
	go build $(GO_LINK_FLAGS) -o bin/joeffl-admin ./cmd/admin
	$(CODE_SIGN) bin/joeffl
	$(CODE_SIGN) bin/joeffl-admin

dev: assets
	sh scripts/mariadb-spike.sh -- go run $(GO_LINK_FLAGS) ./cmd/server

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

check: assets lint test