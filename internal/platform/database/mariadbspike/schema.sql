DROP TABLE IF EXISTS spike_possession_states;
DROP TABLE IF EXISTS spike_possession_events;
DROP TABLE IF EXISTS spike_firearms;
DROP TABLE IF EXISTS spike_organizations;

CREATE TABLE spike_organizations (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    display_name VARCHAR(120) NOT NULL,
    PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE spike_firearms (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    serial_number VARCHAR(100) NOT NULL,
    PRIMARY KEY (organization_id, id),
    CONSTRAINT spike_firearms_organization_fk
        FOREIGN KEY (organization_id)
        REFERENCES spike_organizations (id)
        ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE spike_possession_events (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    firearm_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    from_version BIGINT UNSIGNED NOT NULL,
    to_version BIGINT UNSIGNED NOT NULL,
    to_status VARCHAR(32) NOT NULL,
    occurred_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (organization_id, id),
    UNIQUE KEY spike_possession_events_version (organization_id, firearm_id, to_version),
    CONSTRAINT spike_possession_events_firearm_fk
        FOREIGN KEY (organization_id, firearm_id)
        REFERENCES spike_firearms (organization_id, id)
        ON DELETE RESTRICT,
    CONSTRAINT spike_possession_events_version_check
        CHECK (to_version = from_version + 1)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE spike_possession_states (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    firearm_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    status VARCHAR(32) NOT NULL,
    version BIGINT UNSIGNED NOT NULL,
    last_event_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (organization_id, firearm_id),
    CONSTRAINT spike_possession_states_firearm_fk
        FOREIGN KEY (organization_id, firearm_id)
        REFERENCES spike_firearms (organization_id, id)
        ON DELETE RESTRICT,
    CONSTRAINT spike_possession_states_event_fk
        FOREIGN KEY (organization_id, last_event_id)
        REFERENCES spike_possession_events (organization_id, id)
        ON DELETE RESTRICT,
    CONSTRAINT spike_possession_states_version_check
        CHECK (version > 0)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;