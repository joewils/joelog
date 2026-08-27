-- +goose Up
ALTER TABLE memberships RENAME TO memberships_legacy;

CREATE TABLE memberships (
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'collaborator', 'guest', 'inspector')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (organization_id, user_id)
) STRICT;

INSERT INTO memberships (organization_id, user_id, role, created_at, updated_at)
SELECT organization_id, user_id, role, created_at, updated_at
FROM memberships_legacy;

DROP TABLE memberships_legacy;

ALTER TABLE invitations RENAME TO invitations_legacy;

CREATE TABLE invitations (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email TEXT NOT NULL COLLATE NOCASE,
    role TEXT NOT NULL CHECK (role IN ('admin', 'collaborator', 'guest', 'inspector')),
    token_digest BLOB NOT NULL UNIQUE,
    invited_by_user_id TEXT NOT NULL REFERENCES users(id),
    expires_at TEXT NOT NULL,
    accepted_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (expires_at > created_at)
) STRICT;

INSERT INTO invitations (
    id, organization_id, email, role, token_digest, invited_by_user_id,
    expires_at, accepted_at, revoked_at, created_at
)
SELECT id, organization_id, email, role, token_digest, invited_by_user_id,
       expires_at, accepted_at, revoked_at, created_at
FROM invitations_legacy;

DROP TABLE invitations_legacy;

CREATE UNIQUE INDEX invitations_one_pending_email_per_organization
    ON invitations (organization_id, email)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;

-- +goose Down
DELETE FROM invitations WHERE role = 'inspector';
DELETE FROM memberships WHERE role = 'inspector';

ALTER TABLE memberships RENAME TO memberships_m3;

CREATE TABLE memberships (
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'collaborator', 'guest')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (organization_id, user_id)
) STRICT;

INSERT INTO memberships (organization_id, user_id, role, created_at, updated_at)
SELECT organization_id, user_id, role, created_at, updated_at FROM memberships_m3;
DROP TABLE memberships_m3;

ALTER TABLE invitations RENAME TO invitations_m3;

CREATE TABLE invitations (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email TEXT NOT NULL COLLATE NOCASE,
    role TEXT NOT NULL CHECK (role IN ('admin', 'collaborator', 'guest')),
    token_digest BLOB NOT NULL UNIQUE,
    invited_by_user_id TEXT NOT NULL REFERENCES users(id),
    expires_at TEXT NOT NULL,
    accepted_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (expires_at > created_at)
) STRICT;

INSERT INTO invitations (
    id, organization_id, email, role, token_digest, invited_by_user_id,
    expires_at, accepted_at, revoked_at, created_at
)
SELECT id, organization_id, email, role, token_digest, invited_by_user_id,
       expires_at, accepted_at, revoked_at, created_at
FROM invitations_m3;
DROP TABLE invitations_m3;

CREATE UNIQUE INDEX invitations_one_pending_email_per_organization
    ON invitations (organization_id, email)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;