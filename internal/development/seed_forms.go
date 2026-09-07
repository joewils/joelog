package development

import (
	"context"
	"fmt"

	"github.com/joewils/joeffl/internal/forms4473"
	"github.com/joewils/joeffl/internal/organizations"
)

const developmentFormTransaction = "DEV-4473-0001"

func ensureForms4473(ctx context.Context, inv *inventoryContext, encryptionKey []byte, actorID string) (int, error) {
	service, err := forms4473.NewService(inv.store, actorID, organizations.RoleOwner, encryptionKey)
	if err != nil {
		return 0, fmt.Errorf("create development Form 4473 service: %w", err)
	}
	record, ok := inv.records["DEV-R-005"]
	if !ok {
		return formCount(ctx, inv)
	}
	var exists int
	if err := inv.store.DB().QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM form_4473_records WHERE organization_id = ? AND transaction_number = ?)
	`, inv.orgID, developmentFormTransaction).Scan(&exists); err != nil {
		return 0, fmt.Errorf("check development Form 4473: %w", err)
	}
	if exists == 1 {
		return formCount(ctx, inv)
	}

	answers := make(map[string]string, len(forms4473.CurrentDefinition.Questions))
	for _, question := range forms4473.CurrentDefinition.Questions {
		if question.ID == "21.a" {
			answers[question.ID] = "yes"
			continue
		}
		answers[question.ID] = "no"
	}
	responses := forms4473.Responses{
		SectionB: forms4473.Transferee{
			FullName: "Jordan Buyer", Address: "88 Meadow Lane", City: "Bend", State: "OR",
			PostalCode: "97701", County: "Deschutes", ResidenceInCity: "yes",
			BirthDate: "1990-04-15", BirthPlace: "Oregon, USA", Sex: "male",
			Height: "5'10\"", Weight: "175", Citizenship: "United States",
			Ethnicity: "Not Hispanic or Latino", Race: "White",
		},
		Eligibility: answers,
	}
	if _, err := service.CreateDraft(ctx, forms4473.DraftInput{
		TransactionNumber: developmentFormTransaction,
		Responses:         responses,
		Firearms:          []forms4473.FirearmSelection{{FirearmID: record.ID}},
	}); err != nil {
		return 0, fmt.Errorf("create development Form 4473 draft: %w", err)
	}
	return formCount(ctx, inv)
}

func formCount(ctx context.Context, inv *inventoryContext) (int, error) {
	var count int
	if err := inv.store.DB().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM form_4473_records WHERE organization_id = ?
	`, inv.orgID).Scan(&count); err != nil {
		return 0, fmt.Errorf("count development Form 4473 records: %w", err)
	}
	return count, nil
}
