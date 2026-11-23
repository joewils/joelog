-- +goose Up
ALTER TABLE mcp_oauth_grants ADD KEY mcp_oauth_grants_client (client_id);

CREATE TABLE mcp_oauth_clients (
    client_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    client_name VARCHAR(160) NOT NULL,
    redirect_uris JSON NOT NULL,
    scopes TEXT CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    source VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    token_endpoint_auth_method VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    last_used_at BIGINT UNSIGNED,
    disabled_at BIGINT UNSIGNED,
    PRIMARY KEY (client_id),
    KEY mcp_oauth_clients_retention (source, created_at),
    CONSTRAINT mcp_oauth_clients_source_check CHECK (source IN ('legacy', 'static', 'dcr')),
    CONSTRAINT mcp_oauth_clients_auth_check CHECK (token_endpoint_auth_method = 'none')
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

-- Serializes registry writes and enforces a global DCR budget across processes.
CREATE TABLE mcp_oauth_registration_budget (
    singleton_id TINYINT UNSIGNED NOT NULL,
    window_start BIGINT UNSIGNED NOT NULL DEFAULT 0,
    registrations INT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (singleton_id),
    CONSTRAINT mcp_oauth_registration_budget_singleton CHECK (singleton_id = 1)
) ENGINE=InnoDB;
INSERT INTO mcp_oauth_registration_budget (singleton_id) VALUES (1);

CREATE TABLE mcp_oauth_authorization_returns (
    token_digest BINARY(32) NOT NULL,
    request_uri VARBINARY(8192) NOT NULL,
    expires_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (token_digest),
    KEY mcp_oauth_authorization_returns_expiry (expires_at)
) ENGINE=InnoDB;

-- +goose Down
-- Forward-only: use a schema-compatible rollback build or restore to a new DB.
SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'MCP client registry migration is forward-only';
