-- +goose Up
CREATE TABLE user_subscriptions (
    user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    plan VARCHAR(32) NOT NULL DEFAULT 'starter',
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    current_period_end VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    version BIGINT UNSIGNED NOT NULL DEFAULT 1,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (user_id),
    CONSTRAINT user_subscriptions_user_fk FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT user_subscriptions_plan_check CHECK (plan IN ('starter', 'collector', 'collector_plus')),
    CONSTRAINT user_subscriptions_status_check CHECK (status IN ('active', 'past_due', 'grace_period', 'canceled', 'expired'))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

-- Each owner keeps the best plan currently held by any collection they own.
INSERT INTO user_subscriptions (user_id, plan, status, current_period_end)
SELECT ranked.user_id, ranked.plan, ranked.status, ranked.current_period_end
FROM (
    SELECT memberships.user_id, subscriptions.plan, subscriptions.status, subscriptions.current_period_end,
           ROW_NUMBER() OVER (
               PARTITION BY memberships.user_id
               ORDER BY CASE WHEN subscriptions.status IN ('active', 'past_due', 'grace_period') THEN 0 ELSE 1 END,
                        FIELD(subscriptions.plan, 'collector_plus', 'collector', 'starter'),
                        subscriptions.organization_id
           ) AS position
    FROM memberships
    JOIN organization_subscriptions subscriptions ON subscriptions.organization_id = memberships.organization_id
    WHERE memberships.role = 'owner' AND subscriptions.plan <> 'starter'
) ranked
WHERE ranked.position = 1;

DROP TABLE organization_subscriptions;

-- +goose Down
CREATE TABLE organization_subscriptions (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    plan VARCHAR(32) NOT NULL DEFAULT 'starter',
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    current_period_end VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id),
    CONSTRAINT organization_subscriptions_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT organization_subscriptions_plan_check CHECK (plan IN ('starter', 'collector', 'collector_plus')),
    CONSTRAINT organization_subscriptions_status_check CHECK (status IN ('active', 'past_due', 'grace_period', 'canceled', 'expired'))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

INSERT INTO organization_subscriptions (organization_id, plan, status, current_period_end)
SELECT organizations.id, COALESCE(subscriptions.plan, 'starter'), COALESCE(subscriptions.status, 'active'),
       subscriptions.current_period_end
FROM organizations
LEFT JOIN user_subscriptions subscriptions ON subscriptions.user_id = (
    SELECT memberships.user_id FROM memberships
    WHERE memberships.organization_id = organizations.id AND memberships.role = 'owner'
    ORDER BY memberships.created_at, memberships.user_id
    LIMIT 1
);

DROP TABLE user_subscriptions;
