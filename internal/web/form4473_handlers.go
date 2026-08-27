package web

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/joewils/joeffl/internal/forms4473"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
)

type forms4473PageData struct {
	OrganizationName string
	CSRFToken        string
	CanWrite         bool
	Definition       forms4473.Definition
	Records          []forms4473.Record
	Firearms         []inventory.Record
	Input            forms4473.DraftInput
	Error            string
}

type form4473DetailData struct {
	OrganizationName   string
	CSRFToken          string
	CanWrite           bool
	CanAdmin           bool
	Definition         forms4473.Definition
	Record             forms4473.Record
	Input              forms4473.DraftInput
	AvailableDocuments []forms4473.LinkedDocument
	Error              string
}

func (handlers *authHandlers) registerForms4473(mux *http.ServeMux) {
	wrap := func(handler http.HandlerFunc) http.Handler {
		return handlers.requireUser(handlers.requireVerified(handlers.requireTenant(handler)))
	}
	mux.Handle("GET /app/forms-4473", wrap(handlers.showForms4473))
	mux.Handle("POST /app/forms-4473", wrap(handlers.createForm4473))
	mux.Handle("GET /app/forms-4473/{formID}", wrap(handlers.showForm4473))
	mux.Handle("POST /app/forms-4473/{formID}/save", wrap(handlers.saveForm4473))
	mux.Handle("POST /app/forms-4473/{formID}/transferee-certification", wrap(handlers.certifyForm4473Transferee))
	mux.Handle("POST /app/forms-4473/{formID}/nics", wrap(handlers.recordForm4473NICS))
	mux.Handle("POST /app/forms-4473/{formID}/finalization", wrap(handlers.finalizeForm4473))
	mux.Handle("POST /app/forms-4473/{formID}/corrections", wrap(handlers.correctForm4473))
	mux.Handle("POST /app/forms-4473/{formID}/documents", wrap(handlers.linkForm4473Document))
	mux.Handle("POST /app/forms-4473/{formID}/void", wrap(handlers.voidForm4473))
}

func (handlers *authHandlers) showForms4473(response http.ResponseWriter, request *http.Request) {
	handlers.renderForms4473(response, request, http.StatusOK, "", forms4473.DraftInput{})
}

func (handlers *authHandlers) createForm4473(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 128<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	input := parseForm4473Draft(request)
	service, err := requestForms4473Service(handlers, request)
	var record forms4473.Record
	if err == nil {
		record, err = service.CreateDraft(request.Context(), input)
	}
	if err != nil {
		handlers.renderForms4473(response, request, form4473ErrorStatus(err), err.Error(), input)
		return
	}
	http.Redirect(response, request, "/app/forms-4473/"+record.ID, http.StatusSeeOther)
}

func (handlers *authHandlers) showForm4473(response http.ResponseWriter, request *http.Request) {
	handlers.renderForm4473(response, request, http.StatusOK, "")
}

func (handlers *authHandlers) saveForm4473(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 128<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	service, err := requestForms4473Service(handlers, request)
	if err == nil {
		current, loadErr := service.Get(request.Context(), request.PathValue("formID"))
		if loadErr != nil {
			err = loadErr
		} else {
			_, err = service.SaveDraft(request.Context(), current.ID, parseForm4473Responses(request), firearmSelections(current.Firearms))
		}
	}
	handlers.form4473ActionResult(response, request, err)
}

func (handlers *authHandlers) certifyForm4473Transferee(response http.ResponseWriter, request *http.Request) {
	handlers.form4473SimpleAction(response, request, func(service *forms4473.Service) error {
		return service.CertifyTransferee(request.Context(), request.PathValue("formID"), request.PostFormValue("signer_name"))
	})
}

func (handlers *authHandlers) finalizeForm4473(response http.ResponseWriter, request *http.Request) {
	handlers.form4473SimpleAction(response, request, func(service *forms4473.Service) error {
		return service.Finalize(request.Context(), request.PathValue("formID"), request.PostFormValue("signer_name"))
	})
}

func (handlers *authHandlers) recordForm4473NICS(response http.ResponseWriter, request *http.Request) {
	handlers.form4473SimpleAction(response, request, func(service *forms4473.Service) error {
		_, err := service.RecordNICS(request.Context(), request.PathValue("formID"), forms4473.NICSInput{
			Status: request.PostFormValue("status"), TransactionNumber: request.PostFormValue("transaction_number"),
			ContactedAt: request.PostFormValue("contacted_at"), ResponseAt: request.PostFormValue("response_at"),
			TransferAllowedAt: request.PostFormValue("transfer_allowed_at"), AdditionalDelayReceivedAt: request.PostFormValue("additional_delay_received_at"),
			Under21NoResponse: request.PostFormValue("under_21_no_response") == "1", ExceptionReason: request.PostFormValue("exception_reason"),
		})
		return err
	})
}

func (handlers *authHandlers) correctForm4473(response http.ResponseWriter, request *http.Request) {
	handlers.form4473SimpleAction(response, request, func(service *forms4473.Service) error {
		current, err := service.Get(request.Context(), request.PathValue("formID"))
		if err != nil {
			return err
		}
		_, err = service.Correct(request.Context(), current.ID, forms4473.CorrectionInput{
			Reason: request.PostFormValue("reason"), SignerName: request.PostFormValue("signer_name"),
			Responses: parseForm4473Responses(request), Firearms: firearmSelections(current.Firearms),
		})
		return err
	})
}

func (handlers *authHandlers) linkForm4473Document(response http.ResponseWriter, request *http.Request) {
	handlers.form4473SimpleAction(response, request, func(service *forms4473.Service) error {
		return service.LinkDocument(request.Context(), request.PathValue("formID"), request.PostFormValue("document_id"))
	})
}

func (handlers *authHandlers) voidForm4473(response http.ResponseWriter, request *http.Request) {
	handlers.form4473SimpleAction(response, request, func(service *forms4473.Service) error {
		return service.Void(request.Context(), request.PathValue("formID"), request.PostFormValue("reason"))
	})
}

func (handlers *authHandlers) form4473SimpleAction(response http.ResponseWriter, request *http.Request, action func(*forms4473.Service) error) {
	request.Body = http.MaxBytesReader(response, request.Body, 32<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	service, err := requestForms4473Service(handlers, request)
	if err == nil {
		err = action(service)
	}
	handlers.form4473ActionResult(response, request, err)
}

func (handlers *authHandlers) form4473ActionResult(response http.ResponseWriter, request *http.Request, err error) {
	if err != nil {
		handlers.renderForm4473(response, request, form4473ErrorStatus(err), err.Error())
		return
	}
	http.Redirect(response, request, "/app/forms-4473/"+request.PathValue("formID"), http.StatusSeeOther)
}

func (handlers *authHandlers) renderForms4473(response http.ResponseWriter, request *http.Request, status int, message string, input forms4473.DraftInput) {
	service, err := requestForms4473Service(handlers, request)
	if err != nil {
		http.Error(response, "create Form 4473 service", http.StatusInternalServerError)
		return
	}
	records, err := service.List(request.Context())
	if err != nil {
		http.Error(response, err.Error(), form4473ErrorStatus(err))
		return
	}
	inventoryService, err := requestInventoryService(request)
	if err != nil {
		http.Error(response, "create inventory service", http.StatusInternalServerError)
		return
	}
	page, err := inventoryService.SearchRecords(request.Context(), inventory.InventoryQuery{Status: "on_hand", Page: 1, PageSize: 100})
	if err != nil {
		http.Error(response, "load available firearms", http.StatusInternalServerError)
		return
	}
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	organization := currentOrganization(request.Context())
	handlers.render(response, status, "forms-4473", forms4473PageData{
		OrganizationName: organization.DisplayName, CSRFToken: token, CanWrite: organizations.Role(organization.Role).CanWriteInventory(),
		Definition: forms4473.CurrentDefinition, Records: records, Firearms: page.Records, Input: input, Error: message,
	})
}

func (handlers *authHandlers) renderForm4473(response http.ResponseWriter, request *http.Request, status int, message string) {
	service, err := requestForms4473Service(handlers, request)
	if err != nil {
		http.Error(response, "create Form 4473 service", http.StatusInternalServerError)
		return
	}
	record, err := service.Get(request.Context(), request.PathValue("formID"))
	if err != nil {
		http.Error(response, err.Error(), form4473ErrorStatus(err))
		return
	}
	documents, err := service.AvailableDocuments(request.Context(), record.ID)
	if err != nil {
		http.Error(response, "load Form 4473 documents", form4473ErrorStatus(err))
		return
	}
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	organization := currentOrganization(request.Context())
	role := organizations.Role(organization.Role)
	handlers.render(response, status, "form-4473", form4473DetailData{
		OrganizationName: organization.DisplayName, CSRFToken: token, CanWrite: role.CanWriteInventory(), CanAdmin: role == organizations.RoleOwner || role == organizations.RoleAdmin,
		Definition: forms4473.CurrentDefinition, Record: record, Input: forms4473.DraftInput{Responses: record.Responses, Firearms: firearmSelections(record.Firearms)},
		AvailableDocuments: documents, Error: message,
	})
}

func parseForm4473Draft(request *http.Request) forms4473.DraftInput {
	form := parsedForm(request)
	selections := make([]forms4473.FirearmSelection, 0, len(form["firearm_id"]))
	for _, firearmID := range form["firearm_id"] {
		selections = append(selections, forms4473.FirearmSelection{FirearmID: firearmID, PrivatelyMade: request.PostFormValue("pmf_"+firearmID) == "1"})
	}
	return forms4473.DraftInput{TransactionNumber: request.PostFormValue("transaction_number"), Responses: parseForm4473Responses(request), Firearms: selections}
}

func parsedForm(request *http.Request) url.Values {
	if request.Form == nil {
		_ = request.ParseForm()
	}
	return request.Form
}

func parseForm4473Responses(request *http.Request) forms4473.Responses {
	eligibility := make(map[string]string, len(forms4473.CurrentDefinition.Questions))
	for _, question := range forms4473.CurrentDefinition.Questions {
		eligibility[question.ID] = request.PostFormValue("answer_" + question.ID)
	}
	return forms4473.Responses{
		SectionB: forms4473.Transferee{
			FullName: request.PostFormValue("full_name"), Address: request.PostFormValue("address"), City: request.PostFormValue("city"), State: strings.ToUpper(request.PostFormValue("state")), PostalCode: request.PostFormValue("postal_code"),
			County: request.PostFormValue("county"), ResidenceInCity: request.PostFormValue("residence_in_city_limits"), BirthDate: request.PostFormValue("birth_date"), BirthPlace: request.PostFormValue("birth_place"),
			Sex: request.PostFormValue("sex"), Height: request.PostFormValue("height"), Weight: request.PostFormValue("weight"), Citizenship: request.PostFormValue("citizenship"), AlienNumber: request.PostFormValue("alien_number"),
			SocialSecurity: request.PostFormValue("social_security_number"), UPIN: request.PostFormValue("upin"), Ethnicity: request.PostFormValue("ethnicity"), Race: request.PostFormValue("race"), EligibilityNotes: request.PostFormValue("eligibility_notes"),
		},
		Eligibility: eligibility,
		SectionD:    forms4473.TransferorReview{TransferDate: request.PostFormValue("transfer_date"), TransactionType: request.PostFormValue("transaction_type"), LicenseID: request.PostFormValue("license_id"), PermitNumber: request.PostFormValue("permit_number"), ExceptionReason: request.PostFormValue("transfer_exception_reason")},
	}
}

func firearmSelections(firearms []forms4473.Firearm) []forms4473.FirearmSelection {
	selections := make([]forms4473.FirearmSelection, 0, len(firearms))
	for _, firearm := range firearms {
		selections = append(selections, forms4473.FirearmSelection{FirearmID: firearm.FirearmID, PrivatelyMade: firearm.PrivatelyMade})
	}
	return selections
}

func requestForms4473Service(handlers *authHandlers, request *http.Request) (*forms4473.Service, error) {
	organization := currentOrganization(request.Context())
	return forms4473.NewService(currentTenantStore(request.Context()), currentUser(request.Context()).ID, organizations.Role(organization.Role), handlers.form4473Key)
}

func form4473ErrorStatus(err error) int {
	switch {
	case errors.Is(err, forms4473.ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, forms4473.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, forms4473.ErrInvalidState):
		return http.StatusConflict
	default:
		return http.StatusUnprocessableEntity
	}
}
