.PHONY: assets build check db-down db-up dev migrate-down migrate-up setup test

DATABASE_URL ?= postgres://joeffl:joeffl@localhost:5432/joeffl?sslmode=disable
GOOSE_VERSION ?= v3.24.3
GO_LINK_FLAGS :=

ifeq ($(shell uname -s),Darwin)
GO_LINK_FLAGS := -ldflags=-linkmode=external
endif

setup:
	npm install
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

check: assets test

db-up:
	docker compose up -d db

db-down:
	docker compose down

migrate-up:
	go run github.com/pressly/goose/v3/cmd/goose@$(GOOSE_VERSION) -dir migrations postgres "$(DATABASE_URL)" up

migrate-down:
	go run github.com/pressly/goose/v3/cmd/goose@$(GOOSE_VERSION) -dir migrations postgres "$(DATABASE_URL)" down