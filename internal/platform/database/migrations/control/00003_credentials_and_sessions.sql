-- +goose Up
CREATE TABLE password_credentials (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    password_hash TEXT NOT NULL,
    password_changed_at INTEGER NOT NULL DEFAULT (unixepoch()),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CHECK (length(password_hash) BETWEEN 40 AND 512)
) STRICT;

CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_digest BLOB NOT NULL UNIQUE,
    audience_host TEXT NOT NULL COLLATE NOCASE,
    expires_at INTEGER NOT NULL,
    last_seen_at INTEGER,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CHECK (length(id) = 36),
    CHECK (length(token_digest) = 32),
    CHECK (length(audience_host) BETWEEN 1 AND 253),
    CHECK (audience_host = lower(audience_host)),
    CHECK (instr(audience_host, '/') = 0),
    CHECK (expires_at > created_at)
) STRICT;

CREATE INDEX sessions_user_active
    ON sessions (user_id, expires_at)
    WHERE revoked_at IS NULL;

CREATE INDEX sessions_expiry ON sessions (expires_at);

-- +goose Down
DROP TABLE sessions;
DROP TABLE password_credentials;