package inventory

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/organizations"
)

func TestInventorySearchAgainstTenThousandRecordFixture(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "large-query")
	defer store.Close()
	service, _ := NewService(store, ownerID, organizations.RoleOwner)
	book, contact := createRecordFixtures(t, service)

	tx, err := store.DB().BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		t.Fatalf("begin large fixture: %v", err)
	}
	recordStatement, err := tx.Prepare(`
		INSERT INTO firearm_records (organization_id, id, book_id, record_number, status, current_version, created_by_user_id)
		VALUES (?, ?, ?, ?, 'on_hand', 1, ?)
	`)
	if err != nil {
		t.Fatalf("prepare large fixture records: %v", err)
	}
	defer recordStatement.Close()
	versionStatement, err := tx.Prepare(`
		INSERT INTO firearm_record_versions (
			organization_id, firearm_id, version, change_kind, serial_number, manufacturer, model, caliber,
			firearm_type, acquisition_date, acquisition_contact_id, created_by_user_id
		) VALUES (?, ?, 1, 'acquisition', ?, ?, ?, '.22 LR', 'Rifle', '2026-08-27', ?, ?)
	`)
	if err != nil {
		t.Fatalf("prepare large fixture versions: %v", err)
	}
	defer versionStatement.Close()
	for index := 1; index <= 10_000; index++ {
		recordID, err := uuid.NewV7()
		if err != nil {
			t.Fatalf("generate fixture ID: %v", err)
		}
		if _, err := recordStatement.Exec(firstOrganizationID, recordID.String(), book.ID, index, ownerID); err != nil {
			t.Fatalf("insert fixture record %d: %v", index, err)
		}
		manufacturer := "Ruger"
		if index%2 == 0 {
			manufacturer = "Colt"
		}
		if _, err := versionStatement.Exec(firstOrganizationID, recordID.String(), fmt.Sprintf("LOAD-%05d", index), manufacturer, fmt.Sprintf("Model %d", index%25), contact.ID, ownerID); err != nil {
			t.Fatalf("insert fixture version %d: %v", index, err)
		}
		if _, err := service.initializePossession(context.Background(), tx, recordID.String(), ""); err != nil {
			t.Fatalf("initialize fixture possession %d: %v", index, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit large fixture: %v", err)
	}

	searchContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	page, err := service.SearchRecords(searchContext, InventoryQuery{Search: "LOAD-09999", BookID: book.ID, Status: "on_hand"})
	if err != nil {
		t.Fatalf("search large fixture: %v", err)
	}
	if page.TotalItems != 1 || len(page.Records) != 1 || page.Records[0].SerialNumber != "LOAD-09999" {
		t.Fatalf("unexpected large fixture search result: %#v", page)
	}

	pageContext, cancelPage := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelPage()
	page, err = service.SearchRecords(pageContext, InventoryQuery{BookID: book.ID, Status: "on_hand", Page: 50, PageSize: 100})
	if err != nil {
		t.Fatalf("paginate large fixture: %v", err)
	}
	if page.TotalItems != 10_000 || page.TotalPages != 100 || len(page.Records) != 100 {
		t.Fatalf("unexpected large fixture page: total=%d pages=%d records=%d", page.TotalItems, page.TotalPages, len(page.Records))
	}
}
