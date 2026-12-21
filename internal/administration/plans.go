package administration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/joewils/joeffl/internal/entitlements"
)

type SetUserPlanInput struct {
	UserID           string
	Plan             entitlements.Plan
	Status           string
	CurrentPeriodEnd string
	ExpectedVersion  int64
	Reason           string
	RequestID        string
}

type UserPlan struct {
	UserID           string
	Plan             entitlements.Plan
	Status           string
	CurrentPeriodEnd string
	Version          int64
	OwnedCollections int64
}

// SetUserPlan assigns or adjusts a user's plan, which applies to every
// collection the user owns. ExpectedVersion is 0 while the user is on the
// implicit Starter plan.
func (service *Service) SetUserPlan(ctx context.Context, actor Actor, input SetUserPlanInput) (UserPlan, error) {
	if err := service.authorize(ctx, actor, CapabilityUsersPlanManage); err != nil {
		return UserPlan{}, err
	}
	if err := validateID(actor.UserID); err != nil {
		return UserPlan{}, ErrForbidden
	}
	if input.ExpectedVersion < 0 {
		return UserPlan{}, errors.New("expected plan version must not be negative")
	}
	return service.setUserPlan(ctx, actor.UserID, input, true)
}

// SetUserPlanFromConsole assigns a plan from the trusted operator CLI.
func (service *Service) SetUserPlanFromConsole(ctx context.Context, input SetUserPlanInput) (UserPlan, error) {
	return service.setUserPlan(ctx, "", input, false)
}

func (service *Service) setUserPlan(ctx context.Context, actorUserID string, input SetUserPlanInput, checkVersion bool) (UserPlan, error) {
	if err := validateID(input.UserID); err != nil {
		return UserPlan{}, err
	}
	if !entitlements.ValidPlan(input.Plan) {
		return UserPlan{}, errors.New("plan must be starter, collector, or collector_plus")
	}
	status := strings.TrimSpace(input.Status)
	if status == "" {
		status = "active"
	}
	if !entitlements.ValidSubscriptionStatus(status) {
		return UserPlan{}, errors.New("invalid plan status")
	}
	periodEnd, err := normalizePeriodEnd(input.CurrentPeriodEnd)
	if err != nil {
		return UserPlan{}, err
	}
	reason, err := normalizeReason(input.Reason)
	if err != nil {
		return UserPlan{}, err
	}

	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return UserPlan{}, fmt.Errorf("begin user plan change: %w", err)
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id = ? FOR UPDATE`, input.UserID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return UserPlan{}, ErrNotFound
	} else if err != nil {
		return UserPlan{}, fmt.Errorf("lock plan user: %w", err)
	}
	previous := UserPlan{Plan: entitlements.PlanStarter, Status: "active"}
	err = tx.QueryRowContext(ctx, `
		SELECT plan, status, COALESCE(current_period_end, ''), version
		FROM user_subscriptions WHERE user_id = ? FOR UPDATE
	`, input.UserID).Scan(&previous.Plan, &previous.Status, &previous.CurrentPeriodEnd, &previous.Version)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return UserPlan{}, fmt.Errorf("lock user plan: %w", err)
	}
	if checkVersion && previous.Version != input.ExpectedVersion {
		return UserPlan{}, ErrConflict
	}

	now := service.now().UTC()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_subscriptions (user_id, plan, status, current_period_end, version, created_at, updated_at)
		VALUES (?, ?, ?, NULLIF(?, ''), 1, ?, ?)
		ON DUPLICATE KEY UPDATE plan = VALUES(plan), status = VALUES(status),
		                        current_period_end = VALUES(current_period_end),
		                        version = version + 1, updated_at = VALUES(updated_at)
	`, input.UserID, input.Plan, status, periodEnd, formatTime(now), formatTime(now)); err != nil {
		return UserPlan{}, fmt.Errorf("update user plan: %w", err)
	}
	result := UserPlan{
		UserID: input.UserID, Plan: input.Plan, Status: status, CurrentPeriodEnd: periodEnd,
		Version: previous.Version + 1,
	}
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM memberships WHERE user_id = ? AND role = 'owner'
	`, input.UserID).Scan(&result.OwnedCollections); err != nil {
		return UserPlan{}, fmt.Errorf("count owned collections: %w", err)
	}
	if err := appendAudit(ctx, tx, auditEntry{
		ActorUserID: actorUserID, Action: "platform.user.plan_changed", SubjectType: "user",
		SubjectID: input.UserID, Reason: reason, RequestID: input.RequestID,
		Payload: map[string]any{
			"from_plan": previous.Plan, "from_status": previous.Status, "from_period_end": previous.CurrentPeriodEnd,
			"to_plan": input.Plan, "to_status": status, "to_period_end": periodEnd,
			"owned_collections": result.OwnedCollections,
		},
		OccurredAt: now,
	}); err != nil {
		return UserPlan{}, err
	}
	if err := tx.Commit(); err != nil {
		return UserPlan{}, fmt.Errorf("commit user plan change: %w", err)
	}
	return result, nil
}

// normalizePeriodEnd accepts a date (end of that UTC day) or an RFC 3339 time.
func normalizePeriodEnd(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if day, err := time.Parse("2006-01-02", value); err == nil {
		return day.Add(24*time.Hour - time.Microsecond).UTC().Format(time.RFC3339Nano), nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return "", errors.New("plan period end must be a date (YYYY-MM-DD) or RFC 3339 time")
	}
	return parsed.UTC().Format(time.RFC3339Nano), nil
}
