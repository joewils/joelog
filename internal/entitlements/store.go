package entitlements

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// OwnerSubscriptionJoin joins the plan of the collection owner as the
// "subscriptions" alias. Plans belong to users, so every collection a user
// owns shares that user's plan; owners without an assigned plan use Starter.
func OwnerSubscriptionJoin(organizationIDColumn string) string {
	return `LEFT JOIN user_subscriptions subscriptions ON subscriptions.user_id = (
		SELECT plan_owner.user_id FROM memberships plan_owner
		WHERE plan_owner.organization_id = ` + organizationIDColumn + ` AND plan_owner.role = 'owner'
		ORDER BY plan_owner.created_at, plan_owner.user_id
		LIMIT 1
	)`
}

// SubscriptionColumns selects plan, status, and period end from OwnerSubscriptionJoin.
const SubscriptionColumns = `COALESCE(subscriptions.plan, 'starter'), COALESCE(subscriptions.status, 'active'), COALESCE(subscriptions.current_period_end, '')`

// LoadForUpdate resolves the organization's entitlements from its owner's plan
// and locks that plan for the remainder of the transaction. The lock is taken
// even for owners on the implicit Starter plan so that quota checks across all
// of an owner's collections serialize.
func LoadForUpdate(ctx context.Context, tx *sql.Tx, organizationID string, now time.Time) (Entitlements, error) {
	var ownerID string
	err := tx.QueryRowContext(ctx, `
		SELECT user_id FROM memberships
		WHERE organization_id = ? AND role = 'owner'
		ORDER BY created_at, user_id
		LIMIT 1
	`, organizationID).Scan(&ownerID)
	if errors.Is(err, sql.ErrNoRows) {
		return ForPlan(PlanStarter), nil
	}
	if err != nil {
		return Entitlements{}, fmt.Errorf("load organization owner: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_subscriptions (user_id) VALUES (?)
		ON DUPLICATE KEY UPDATE user_id = user_id
	`, ownerID); err != nil {
		return Entitlements{}, fmt.Errorf("lock owner subscription: %w", err)
	}
	var plan Plan
	var status, periodEnd string
	if err := tx.QueryRowContext(ctx, `
		SELECT plan, status, COALESCE(current_period_end, '')
		FROM user_subscriptions
		WHERE user_id = ?
		FOR UPDATE
	`, ownerID).Scan(&plan, &status, &periodEnd); err != nil {
		return Entitlements{}, fmt.Errorf("load owner subscription: %w", err)
	}
	entitlements := ForPlan(EffectivePlan(plan, status, periodEnd, now))
	entitlements.OwnerUserID = ownerID
	return entitlements, nil
}

// OtherOwnedUsage returns the combined usage of every other collection owned by
// the plan holder, so quotas apply across all of an owner's collections. Callers
// must hold the owner lock from LoadForUpdate. Expired storage reservations are
// excluded because they are released lazily per collection.
func OtherOwnedUsage(ctx context.Context, tx *sql.Tx, plan Entitlements, organizationID string, now time.Time) (Usage, error) {
	var usage Usage
	if plan.OwnerUserID == "" {
		return usage, nil
	}
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(counters.lifetime_firearm_count), 0),
		       COALESCE(SUM(counters.document_bytes), 0),
		       COALESCE((
		           SELECT SUM(reservations.byte_size) FROM document_storage_reservations reservations
		           JOIN memberships reservation_owners ON reservation_owners.organization_id = reservations.organization_id
		           WHERE reservation_owners.user_id = ? AND reservation_owners.role = 'owner'
		             AND reservations.organization_id <> ? AND reservations.expires_at > ?
		       ), 0)
		FROM organization_usage counters
		JOIN memberships owners ON owners.organization_id = counters.organization_id
		WHERE owners.user_id = ? AND owners.role = 'owner' AND counters.organization_id <> ?
	`, plan.OwnerUserID, organizationID, now.UTC().Format(time.RFC3339Nano), plan.OwnerUserID, organizationID).Scan(
		&usage.LifetimeFirearmCount, &usage.DocumentBytes, &usage.ReservedDocumentBytes,
	); err != nil {
		return Usage{}, fmt.Errorf("load owner usage across collections: %w", err)
	}
	return usage, nil
}
