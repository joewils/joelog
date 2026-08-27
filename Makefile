.PHONY: assets build check dev lint setup test

GO_LINK_FLAGS :=

ifeq ($(shell uname -s),Darwin)
GO_LINK_FLAGS := -ldflags=-linkmode=external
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

dev: assets
	go run $(GO_LINK_FLAGS) ./cmd/server

test:
	go test $(GO_LINK_FLAGS) ./...

lint:
	go vet ./...

check: assets lint test