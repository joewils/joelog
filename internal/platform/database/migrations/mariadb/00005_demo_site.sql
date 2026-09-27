-- +goose Up
ALTER TABLE memberships
    ADD COLUMN auto_shared TINYINT(1) NOT NULL DEFAULT 0 AFTER role;

CREATE TABLE demo_state (
    id TINYINT UNSIGNED NOT NULL,
    generation BIGINT UNSIGNED NOT NULL DEFAULT 0,
    personal_organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    family_organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    seeded_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    reset_started_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    reset_claim CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    PRIMARY KEY (id),
    CONSTRAINT demo_state_singleton_check CHECK (id = 1),
    CONSTRAINT demo_state_claim_check CHECK ((reset_started_at IS NULL) = (reset_claim IS NULL)),
    CONSTRAINT demo_state_personal_fk FOREIGN KEY (personal_organization_id)
        REFERENCES organizations (id) ON DELETE SET NULL,
    CONSTRAINT demo_state_family_fk FOREIGN KEY (family_organization_id)
        REFERENCES organizations (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

INSERT INTO demo_state (id) VALUES (1);

-- +goose Down
DROP TABLE demo_state;

ALTER TABLE memberships
    DROP COLUMN auto_shared;
