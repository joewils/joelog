package development

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/organizations"
)

//go:embed seedassets/firearm.jpg
var firearmJPEG []byte

//go:embed seedassets/firearm.png
var firearmPNG []byte

//go:embed seedassets/receipt.pdf
var receiptPDF []byte

type documentSeed struct {
	serial   string
	filename string
	declared string
	content  []byte
}

func ensureDocuments(ctx context.Context, inv *inventoryContext, objects documents.ObjectStore, actorID string) (int, error) {
	service, err := documents.NewService(inv.store, objects, actorID, organizations.RoleOwner)
	if err != nil {
		return 0, fmt.Errorf("create development document service: %w", err)
	}
	seeds := []documentSeed{
		{serial: "DEV-R-001", filename: "firearm.jpg", declared: "image/jpeg", content: firearmJPEG},
		{serial: "DEV-R-001", filename: "receipt.pdf", declared: "application/pdf", content: receiptPDF},
		{serial: "DEV-P-001", filename: "firearm.png", declared: "image/png", content: firearmPNG},
	}
	total := 0
	for _, seed := range seeds {
		record, ok := inv.records[seed.serial]
		if !ok {
			continue
		}
		existing, err := service.ListForFirearm(ctx, record.ID)
		if err != nil {
			return total, fmt.Errorf("list development documents for %s: %w", seed.serial, err)
		}
		found := false
		for _, document := range existing {
			if document.Filename == seed.filename {
				found = true
				break
			}
		}
		if found {
			total++
			continue
		}
		if _, err := service.Upload(ctx, documents.UploadInput{
			FirearmID: record.ID, Filename: seed.filename, DeclaredType: seed.declared, Content: seed.content,
		}); err != nil {
			return total, fmt.Errorf("upload development document %s for %s: %w", seed.filename, seed.serial, err)
		}
		total++
	}
	return total, nil
}
