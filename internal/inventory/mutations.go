package inventory

import (
	"context"
	"database/sql"

	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

// ActorRole is the role used by this service, including the live locked role
// when the service is constructed by a delegated mutation transaction.
func (service *Service) ActorRole() organizations.Role { return service.role }

func (service *Service) UpdateLocationChecked(ctx context.Context, id string, input LocationInput, expectedUpdatedAt string) (StorageLocation, error) {
	var result StorageLocation
	err := platformdb.WithTransaction(ctx, service.store.DB(), func(ctx context.Context, tx *sql.Tx) error {
		if err := service.checkLocationRevision(ctx, tx, id, expectedUpdatedAt); err != nil {
			return err
		}
		var err error
		result, err = service.UpdateLocation(ctx, id, input)
		return err
	})
	return result, err
}

func (service *Service) DeactivateLocationChecked(ctx context.Context, id, expectedUpdatedAt string) error {
	return platformdb.WithTransaction(ctx, service.store.DB(), func(ctx context.Context, tx *sql.Tx) error {
		if err := service.checkLocationRevision(ctx, tx, id, expectedUpdatedAt); err != nil {
			return err
		}
		return service.DeactivateLocation(ctx, id)
	})
}

func (service *Service) checkLocationRevision(ctx context.Context, tx *sql.Tx, id, expected string) error {
	if !service.role.CanManageLocations() {
		return ErrForbidden
	}
	if _, err := canonicalUUID(id, "storage location ID"); err != nil {
		return err
	}
	var actual string
	if err := tx.QueryRowContext(ctx, `
		SELECT updated_at FROM storage_locations
		WHERE organization_id = ? AND id = ? AND active = 1 FOR UPDATE
	`, service.store.OrganizationID(), id).Scan(&actual); err != nil {
		if err == sql.ErrNoRows {
			return ErrLocationNotFound
		}
		return err
	}
	if expected == "" || expected != actual {
		return ErrInventoryConflict
	}
	return nil
}
