package entitlements

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

func LoadForUpdate(ctx context.Context, tx *sql.Tx, organizationID string, now time.Time) (Entitlements, error) {
	var plan Plan
	var status, periodEnd string
	if err := tx.QueryRowContext(ctx, `
		SELECT plan, status, COALESCE(current_period_end, '')
		FROM organization_subscriptions
		WHERE organization_id = ?
		FOR UPDATE
	`, organizationID).Scan(&plan, &status, &periodEnd); err != nil {
		return Entitlements{}, fmt.Errorf("load organization subscription: %w", err)
	}
	return ForPlan(EffectivePlan(plan, status, periodEnd, now)), nil
}
