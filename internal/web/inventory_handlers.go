package web

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
)

type inventorySetupPageData struct {
	OrganizationName string
	CSRFToken        string
	CanWrite         bool
	Licenses         []inventory.License
	Error            string
	LicenseInput     inventory.LicenseInput
	BookInput        inventory.BookInput
}

type inventoryPageData struct {
	OrganizationName string
	CSRFToken        string
	CanWrite         bool
	Books            []inventory.BoundBook
	Contacts         []inventory.Contact
	ManagedValues    inventory.ManagedValues
	Page             inventory.RecordPage
	Query            inventory.InventoryQuery
	PreviousURL      string
	NextURL          string
	Error            string
	Input            inventory.AcquisitionInput
	InputPrice       string
}

type contactsPageData struct {
	OrganizationName string
	CSRFToken        string
	CanWrite         bool
	Contacts         []inventory.Contact
	Error            string
	Input            inventory.ContactInput
}

type recordPageData struct {
	OrganizationName string
	CSRFToken        string
	CanWrite         bool
	Record           inventory.Record
	History          []inventory.RecordVersion
	Documents        []documents.Document
	Contacts         []inventory.Contact
	PurchasePrice    string
	Error            string
}

func (handlers *authHandlers) registerInventory(mux *http.ServeMux) {
	wrap := func(handler http.HandlerFunc) http.Handler {
		return handlers.requireUser(handlers.requireVerified(handlers.requireTenant(handler)))
	}
	mux.Handle("GET /app/books", wrap(handlers.showInventorySetup))
	mux.Handle("POST /app/licenses", wrap(handlers.createLicense))
	mux.Handle("POST /app/books", wrap(handlers.createBoundBook))
	mux.Handle("GET /app/contacts", wrap(handlers.showContacts))
	mux.Handle("POST /app/contacts", wrap(handlers.createContact))
	mux.Handle("GET /app/inventory", wrap(handlers.showInventory))
	mux.Handle("POST /app/inventory/acquisitions", wrap(handlers.createAcquisition))
	mux.Handle("GET /app/inventory/{recordID}", wrap(handlers.showRecord))
	mux.Handle("GET /app/inventory/{recordID}/clone", wrap(handlers.cloneRecord))
	mux.Handle("POST /app/inventory/{recordID}/disposition", wrap(handlers.disposeRecord))
	mux.Handle("POST /app/inventory/{recordID}/corrections", wrap(handlers.correctRecord))
}

func (handlers *authHandlers) showContacts(response http.ResponseWriter, request *http.Request) {
	handlers.renderContacts(response, request, http.StatusOK, "", inventory.ContactInput{})
}

func (handlers *authHandlers) createContact(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 32<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	input := inventory.ContactInput{
		ContactType: inventory.ContactType(request.PostFormValue("contact_type")), DisplayName: request.PostFormValue("display_name"),
		FFLNumber: request.PostFormValue("ffl_number"), FFLExpirationDate: request.PostFormValue("ffl_expiration_date"),
		AddressLine1: request.PostFormValue("address_line1"), AddressLine2: request.PostFormValue("address_line2"),
		City: request.PostFormValue("city"), StateCode: request.PostFormValue("state_code"),
		PostalCode: request.PostFormValue("postal_code"), CountryCode: request.PostFormValue("country_code"),
	}
	service, err := requestInventoryService(request)
	if err == nil {
		_, err = service.CreateContact(request.Context(), input)
	}
	if err != nil {
		handlers.renderContacts(response, request, inventoryErrorStatus(err), err.Error(), input)
		return
	}
	http.Redirect(response, request, "/app/contacts", http.StatusSeeOther)
}

func (handlers *authHandlers) showInventory(response http.ResponseWriter, request *http.Request) {
	handlers.renderInventory(response, request, http.StatusOK, "", inventory.AcquisitionInput{})
}

func (handlers *authHandlers) createAcquisition(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 32<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	purchasePrice, err := parseOptionalMoney(request.PostFormValue("purchase_price"))
	input := inventory.AcquisitionInput{
		BookID: request.PostFormValue("book_id"), SerialNumber: request.PostFormValue("serial_number"),
		Manufacturer: request.PostFormValue("manufacturer"), Importer: request.PostFormValue("importer"),
		Model: request.PostFormValue("model"), Caliber: request.PostFormValue("caliber"), FirearmType: request.PostFormValue("firearm_type"),
		AcquisitionDate: request.PostFormValue("acquisition_date"), AcquisitionContactID: request.PostFormValue("acquisition_contact_id"),
		PurchasePriceCents: purchasePrice,
	}
	service, serviceErr := requestInventoryService(request)
	if err == nil {
		err = serviceErr
	}
	var record inventory.Record
	if err == nil {
		record, err = service.Acquire(request.Context(), input)
	}
	if err != nil {
		handlers.renderInventory(response, request, inventoryErrorStatus(err), err.Error(), input)
		return
	}
	http.Redirect(response, request, "/app/inventory/"+record.ID, http.StatusSeeOther)
}

func (handlers *authHandlers) showRecord(response http.ResponseWriter, request *http.Request) {
	handlers.renderRecord(response, request, http.StatusOK, "")
}

func (handlers *authHandlers) cloneRecord(response http.ResponseWriter, request *http.Request) {
	service, err := requestInventoryService(request)
	var input inventory.AcquisitionInput
	if err == nil {
		input, err = service.CloneTemplate(request.Context(), request.PathValue("recordID"))
	}
	if err != nil {
		http.Error(response, err.Error(), inventoryErrorStatus(err))
		return
	}
	handlers.renderInventory(response, request, http.StatusOK, "", input)
}

func (handlers *authHandlers) disposeRecord(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	salePrice, err := parseOptionalMoney(request.PostFormValue("sale_price"))
	service, serviceErr := requestInventoryService(request)
	if err == nil {
		err = serviceErr
	}
	if err == nil {
		_, err = service.Dispose(request.Context(), inventory.DispositionInput{
			RecordID: request.PathValue("recordID"), DispositionDate: request.PostFormValue("disposition_date"),
			DispositionContactID: request.PostFormValue("disposition_contact_id"), SalePriceCents: salePrice,
		})
	}
	if err != nil {
		handlers.renderRecord(response, request, inventoryErrorStatus(err), err.Error())
		return
	}
	http.Redirect(response, request, "/app/inventory/"+request.PathValue("recordID"), http.StatusSeeOther)
}

func (handlers *authHandlers) correctRecord(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 32<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	purchasePrice, err := parseOptionalMoney(request.PostFormValue("purchase_price"))
	service, serviceErr := requestInventoryService(request)
	if err == nil {
		err = serviceErr
	}
	if err == nil {
		_, err = service.Correct(request.Context(), inventory.CorrectionInput{
			RecordID: request.PathValue("recordID"), Reason: request.PostFormValue("reason"),
			SerialNumber: request.PostFormValue("serial_number"), Manufacturer: request.PostFormValue("manufacturer"),
			Importer: request.PostFormValue("importer"), Model: request.PostFormValue("model"),
			Caliber: request.PostFormValue("caliber"), FirearmType: request.PostFormValue("firearm_type"),
			AcquisitionDate: request.PostFormValue("acquisition_date"), AcquisitionContactID: request.PostFormValue("acquisition_contact_id"),
			PurchasePriceCents: purchasePrice,
		})
	}
	if err != nil {
		handlers.renderRecord(response, request, inventoryErrorStatus(err), err.Error())
		return
	}
	http.Redirect(response, request, "/app/inventory/"+request.PathValue("recordID"), http.StatusSeeOther)
}

func (handlers *authHandlers) renderContacts(response http.ResponseWriter, request *http.Request, status int, message string, input inventory.ContactInput) {
	service, err := requestInventoryService(request)
	if err != nil {
		http.Error(response, "create inventory service", http.StatusInternalServerError)
		return
	}
	contacts, err := service.ListContacts(request.Context())
	if err != nil {
		handlers.logger.Error("list contacts", "request_id", RequestID(request.Context()), "organization_id", currentOrganization(request.Context()).ID, "error", err)
		http.Error(response, "load contacts", http.StatusInternalServerError)
		return
	}
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	organization := currentOrganization(request.Context())
	handlers.render(response, status, "contacts", contactsPageData{
		OrganizationName: organization.DisplayName, CSRFToken: token,
		CanWrite: organizations.Role(organization.Role).CanWriteInventory(), Contacts: contacts,
		Error: message, Input: input,
	})
}

func (handlers *authHandlers) renderInventory(response http.ResponseWriter, request *http.Request, status int, message string, input inventory.AcquisitionInput) {
	service, err := requestInventoryService(request)
	if err != nil {
		http.Error(response, "create inventory service", http.StatusInternalServerError)
		return
	}
	licenses, err := service.ListLicenses(request.Context())
	if err != nil {
		http.Error(response, "load bound books", http.StatusInternalServerError)
		return
	}
	contacts, err := service.ListContacts(request.Context())
	if err != nil {
		http.Error(response, "load contacts", http.StatusInternalServerError)
		return
	}
	managedValues, err := service.ListManagedValues(request.Context())
	if err != nil {
		http.Error(response, "load managed values", http.StatusInternalServerError)
		return
	}
	pageNumber, _ := strconv.Atoi(request.URL.Query().Get("page"))
	query := inventory.InventoryQuery{
		Search: request.URL.Query().Get("q"), BookID: request.URL.Query().Get("book"),
		Status: request.URL.Query().Get("status"), Page: pageNumber,
	}
	page, err := service.SearchRecords(request.Context(), query)
	if err != nil {
		if message == "" {
			message = err.Error()
			status = inventoryErrorStatus(err)
		}
		page = inventory.RecordPage{Page: 1, PageSize: 25}
	}
	query.Page = page.Page
	if query.Status == "" {
		query.Status = "on_hand"
	}
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	organization := currentOrganization(request.Context())
	data := inventoryPageData{
		OrganizationName: organization.DisplayName, CSRFToken: token,
		CanWrite: organizations.Role(organization.Role).CanWriteInventory(), Books: flattenBooks(licenses),
		Contacts: contacts, ManagedValues: managedValues, Page: page, Query: query,
		Error: message, Input: input, InputPrice: formatMoneyInput(input.PurchasePriceCents),
	}
	if page.Page > 1 {
		data.PreviousURL = inventoryPageURL(query, page.Page-1)
	}
	if page.Page < page.TotalPages {
		data.NextURL = inventoryPageURL(query, page.Page+1)
	}
	handlers.render(response, status, "inventory", data)
}

func (handlers *authHandlers) renderRecord(response http.ResponseWriter, request *http.Request, status int, message string) {
	service, err := requestInventoryService(request)
	if err != nil {
		http.Error(response, "create inventory service", http.StatusInternalServerError)
		return
	}
	record, err := service.RecordByID(request.Context(), request.PathValue("recordID"))
	if err != nil {
		http.Error(response, err.Error(), inventoryErrorStatus(err))
		return
	}
	history, err := service.RecordHistory(request.Context(), record.ID)
	if err != nil {
		http.Error(response, "load firearm history", http.StatusInternalServerError)
		return
	}
	var recordDocuments []documents.Document
	if handlers.documentObjects != nil && handlers.malwareScanner != nil {
		documentService, serviceErr := requestDocumentService(handlers, request)
		if serviceErr != nil {
			http.Error(response, "create document service", http.StatusInternalServerError)
			return
		}
		recordDocuments, err = documentService.ListForFirearm(request.Context(), record.ID)
		if err != nil {
			http.Error(response, "load firearm documents", documentErrorStatus(err))
			return
		}
	}
	contacts, err := service.ListContacts(request.Context())
	if err != nil {
		http.Error(response, "load contacts", http.StatusInternalServerError)
		return
	}
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	organization := currentOrganization(request.Context())
	handlers.render(response, status, "record", recordPageData{
		OrganizationName: organization.DisplayName, CSRFToken: token,
		CanWrite: organizations.Role(organization.Role).CanWriteInventory(), Record: record,
		History: history, Documents: recordDocuments, Contacts: contacts, PurchasePrice: formatMoneyInput(record.PurchasePriceCents), Error: message,
	})
}

func flattenBooks(licenses []inventory.License) []inventory.BoundBook {
	var books []inventory.BoundBook
	for _, license := range licenses {
		books = append(books, license.Books...)
	}
	return books
}

func inventoryPageURL(query inventory.InventoryQuery, page int) string {
	values := url.Values{}
	if query.Search != "" {
		values.Set("q", query.Search)
	}
	if query.BookID != "" {
		values.Set("book", query.BookID)
	}
	if query.Status != "" {
		values.Set("status", query.Status)
	}
	values.Set("page", strconv.Itoa(page))
	return "/app/inventory?" + values.Encode()
}

func parseOptionalMoney(value string) (*int64, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	if strings.HasPrefix(value, "-") {
		return nil, errors.New("price must not be negative")
	}
	parts := strings.Split(value, ".")
	if len(parts) > 2 || parts[0] == "" || len(parts) == 2 && len(parts[1]) > 2 {
		return nil, errors.New("price must be a decimal amount with at most two decimal places")
	}
	dollars, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return nil, errors.New("price is invalid")
	}
	cents := int64(0)
	if len(parts) == 2 && parts[1] != "" {
		fraction := parts[1]
		if len(fraction) == 1 {
			fraction += "0"
		}
		cents, err = strconv.ParseInt(fraction, 10, 64)
		if err != nil {
			return nil, errors.New("price is invalid")
		}
	}
	if dollars > (1<<63-1-cents)/100 {
		return nil, errors.New("price is too large")
	}
	total := dollars*100 + cents
	return &total, nil
}

func formatMoneyInput(cents *int64) string {
	if cents == nil {
		return ""
	}
	return strconv.FormatInt(*cents/100, 10) + "." + fmtTwoDigits(*cents%100)
}

func fmtTwoDigits(value int64) string {
	if value < 10 {
		return "0" + strconv.FormatInt(value, 10)
	}
	return strconv.FormatInt(value, 10)
}

func (handlers *authHandlers) showInventorySetup(response http.ResponseWriter, request *http.Request) {
	handlers.renderInventorySetup(response, request, http.StatusOK, "", inventory.LicenseInput{}, inventory.BookInput{})
}

func (handlers *authHandlers) createLicense(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 32<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	input := inventory.LicenseInput{
		DisplayName:     request.PostFormValue("display_name"),
		LicenseNumber:   request.PostFormValue("license_number"),
		LicenseType:     inventory.LicenseType(request.PostFormValue("license_type")),
		ExpirationDate:  request.PostFormValue("expiration_date"),
		PremisesAddress: request.PostFormValue("premises_address"),
		City:            request.PostFormValue("city"),
		StateCode:       request.PostFormValue("state_code"),
		PostalCode:      request.PostFormValue("postal_code"),
	}
	service, err := requestInventoryService(request)
	if err == nil {
		_, err = service.CreateLicense(request.Context(), input)
	}
	if err != nil {
		handlers.renderInventorySetup(response, request, inventoryErrorStatus(err), err.Error(), input, inventory.BookInput{})
		return
	}
	http.Redirect(response, request, "/app/books", http.StatusSeeOther)
}

func (handlers *authHandlers) createBoundBook(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	input := inventory.BookInput{
		LicenseID:   request.PostFormValue("license_id"),
		DisplayName: request.PostFormValue("display_name"),
		Category:    inventory.BookCategory(request.PostFormValue("category")),
	}
	service, err := requestInventoryService(request)
	if err == nil {
		_, err = service.CreateBook(request.Context(), input)
	}
	if err != nil {
		handlers.renderInventorySetup(response, request, inventoryErrorStatus(err), err.Error(), inventory.LicenseInput{}, input)
		return
	}
	http.Redirect(response, request, "/app/books", http.StatusSeeOther)
}

func (handlers *authHandlers) renderInventorySetup(response http.ResponseWriter, request *http.Request, status int, message string, licenseInput inventory.LicenseInput, bookInput inventory.BookInput) {
	service, err := requestInventoryService(request)
	if err != nil {
		http.Error(response, "create inventory service", http.StatusInternalServerError)
		return
	}
	licenses, err := service.ListLicenses(request.Context())
	if err != nil {
		handlers.logger.Error("list license profiles", "request_id", RequestID(request.Context()), "organization_id", currentOrganization(request.Context()).ID, "error", err)
		http.Error(response, "load licenses and bound books", http.StatusInternalServerError)
		return
	}
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	organization := currentOrganization(request.Context())
	handlers.render(response, status, "inventory-setup", inventorySetupPageData{
		OrganizationName: organization.DisplayName,
		CSRFToken:        token,
		CanWrite:         organizations.Role(organization.Role).CanWriteInventory(),
		Licenses:         licenses,
		Error:            message,
		LicenseInput:     licenseInput,
		BookInput:        bookInput,
	})
}

func requestInventoryService(request *http.Request) (*inventory.Service, error) {
	organization := currentOrganization(request.Context())
	return inventory.NewService(currentTenantStore(request.Context()), currentUser(request.Context()).ID, organizations.Role(organization.Role))
}

func inventoryErrorStatus(err error) int {
	if errors.Is(err, inventory.ErrForbidden) {
		return http.StatusForbidden
	}
	return http.StatusUnprocessableEntity
}
