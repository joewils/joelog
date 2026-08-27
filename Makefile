.PHONY: accessibility assets build check dev lint security setup test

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
	go run $(GO_LINK_FLAGS) ./cmd/server

test:
	go test $(GO_LINK_FLAGS) ./...

lint:
	go vet ./...

security:
	npm audit --audit-level=high
	govulncheck ./...

accessibility: build
	npm run test:a11y

check: assets lint test