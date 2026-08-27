-- +goose Up
ALTER TABLE organizations
    ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('provisioning', 'active', 'failed'));

CREATE INDEX organizations_status ON organizations (status);

-- +goose Down
DROP INDEX organizations_status;
ALTER TABLE organizations DROP COLUMN status;