-- +goose Up
ALTER TABLE mfa_methods ADD COLUMN last_used_step INTEGER;

-- +goose Down
ALTER TABLE mfa_methods DROP COLUMN last_used_step;