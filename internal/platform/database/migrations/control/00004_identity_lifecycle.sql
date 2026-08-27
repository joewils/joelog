-- +goose Up
CREATE TABLE email_verification_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_digest BLOB NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CHECK (length(id) = 36),
    CHECK (length(token_digest) = 32),
    CHECK (expires_at > created_at)
) STRICT;

CREATE UNIQUE INDEX email_verification_one_active_per_user
    ON email_verification_tokens (user_id)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

CREATE TABLE password_reset_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_digest BLOB NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CHECK (length(id) = 36),
    CHECK (length(token_digest) = 32),
    CHECK (expires_at > created_at)
) STRICT;

CREATE UNIQUE INDEX password_reset_one_active_per_user
    ON password_reset_tokens (user_id)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

CREATE TABLE mfa_methods (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind = 'totp'),
    encrypted_secret BLOB NOT NULL,
    secret_nonce BLOB NOT NULL,
    confirmed_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CHECK (length(id) = 36),
    CHECK (length(secret_nonce) = 12)
) STRICT;

CREATE TABLE mfa_recovery_codes (
    method_id TEXT NOT NULL REFERENCES mfa_methods(id) ON DELETE CASCADE,
    code_digest BLOB NOT NULL,
    used_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (method_id, code_digest),
    CHECK (length(code_digest) = 32)
) STRICT;

-- +goose Down
DROP TABLE mfa_recovery_codes;
DROP TABLE mfa_methods;
DROP TABLE password_reset_tokens;
DROP TABLE email_verification_tokens;