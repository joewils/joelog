package development

import (
	"context"
	"fmt"
	"time"

	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/reports"
)

const developmentAuditName = "Development Rifle Audit"

func ensureReports(ctx context.Context, inv *inventoryContext, actorID, inspectorID string) (int, int, error) {
	service, err := reports.NewService(inv.store, actorID, organizations.RoleOwner)
	if err != nil {
		return 0, 0, fmt.Errorf("create development reports service: %w", err)
	}
	if err := ensureInspectorGrant(ctx, service, inv, inspectorID); err != nil {
		return 0, 0, err
	}
	if err := ensureInventoryAudit(ctx, service, inv); err != nil {
		return 0, 0, err
	}
	grants, err := service.ListInspectorGrants(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("list development inspector grants: %w", err)
	}
	audits, err := service.ListInventoryAudits(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("list development inventory audits: %w", err)
	}
	return len(grants), len(audits), nil
}

func ensureInspectorGrant(ctx context.Context, service *reports.Service, inv *inventoryContext, inspectorID string) error {
	if inspectorID == "" {
		return nil
	}
	grants, err := service.ListInspectorGrants(ctx)
	if err != nil {
		return fmt.Errorf("list development inspector grants: %w", err)
	}
	for _, grant := range grants {
		if grant.InspectorUserID == inspectorID && grant.RevokedAt == "" {
			return nil
		}
	}
	if _, err := service.CreateInspectorGrant(ctx, reports.InspectorGrantInput{
		InspectorUserID: inspectorID,
		BookIDs:         []string{inv.books["rifles"].ID},
		ExpiresAt:       time.Now().UTC().Add(29 * 24 * time.Hour),
	}); err != nil {
		return fmt.Errorf("create development inspector grant: %w", err)
	}
	return nil
}

func ensureInventoryAudit(ctx context.Context, service *reports.Service, inv *inventoryContext) error {
	audits, err := service.ListInventoryAudits(ctx)
	if err != nil {
		return fmt.Errorf("list development inventory audits: %w", err)
	}
	for _, audit := range audits {
		if audit.DisplayName == developmentAuditName {
			return nil
		}
	}
	if _, err := service.CreateInventoryAudit(ctx, developmentAuditName, inv.books["rifles"].ID); err != nil {
		return fmt.Errorf("create development inventory audit: %w", err)
	}
	return nil
}
