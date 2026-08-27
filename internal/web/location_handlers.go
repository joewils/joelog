package web

import (
	"net/http"

	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
)

type locationsPageData struct {
	OrganizationName string
	CSRFToken        string
	CanManage        bool
	Locations        []inventory.StorageLocation
	Licenses         []inventory.License
	Contacts         []inventory.Contact
	Input            inventory.LocationInput
	Error            string
}

func (handlers *authHandlers) showLocations(response http.ResponseWriter, request *http.Request) {
	handlers.renderLocations(response, request, http.StatusOK, "", inventory.LocationInput{})
}

func (handlers *authHandlers) createLocation(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 32<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	input := locationInputFromRequest(request)
	service, err := requestInventoryService(request)
	if err == nil {
		_, err = service.CreateLocation(request.Context(), input)
	}
	if err != nil {
		handlers.renderLocations(response, request, inventoryErrorStatus(err), err.Error(), input)
		return
	}
	http.Redirect(response, request, "/app/locations", http.StatusSeeOther)
}

func (handlers *authHandlers) updateLocation(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 32<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	input := locationInputFromRequest(request)
	service, err := requestInventoryService(request)
	if err == nil {
		_, err = service.UpdateLocation(request.Context(), request.PathValue("locationID"), input)
	}
	if err != nil {
		handlers.renderLocations(response, request, inventoryErrorStatus(err), err.Error(), input)
		return
	}
	http.Redirect(response, request, "/app/locations", http.StatusSeeOther)
}

func (handlers *authHandlers) deactivateLocation(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 8<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	service, err := requestInventoryService(request)
	if err == nil {
		err = service.DeactivateLocation(request.Context(), request.PathValue("locationID"))
	}
	if err != nil {
		handlers.renderLocations(response, request, inventoryErrorStatus(err), err.Error(), inventory.LocationInput{})
		return
	}
	http.Redirect(response, request, "/app/locations", http.StatusSeeOther)
}

func (handlers *authHandlers) renderLocations(response http.ResponseWriter, request *http.Request, status int, message string, input inventory.LocationInput) {
	service, err := requestInventoryService(request)
	if err != nil {
		http.Error(response, "create inventory service", http.StatusInternalServerError)
		return
	}
	locations, err := service.ListLocations(request.Context(), true)
	if err != nil {
		http.Error(response, err.Error(), inventoryErrorStatus(err))
		return
	}
	role := organizations.Role(currentOrganization(request.Context()).Role)
	var licenses []inventory.License
	var contacts []inventory.Contact
	if role.CanManageLocations() {
		licenses, err = service.ListLicenses(request.Context())
		if err == nil {
			contacts, err = service.ListContacts(request.Context())
		}
		if err != nil {
			http.Error(response, "load location references", http.StatusInternalServerError)
			return
		}
	}
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	handlers.render(response, status, "locations", locationsPageData{
		OrganizationName: currentOrganization(request.Context()).DisplayName, CSRFToken: token,
		CanManage: role.CanManageLocations(), Locations: locations, Licenses: licenses, Contacts: contacts,
		Input: input, Error: message,
	})
}

func locationInputFromRequest(request *http.Request) inventory.LocationInput {
	return inventory.LocationInput{
		ParentID: request.PostFormValue("parent_id"), Name: request.PostFormValue("name"),
		Kind:         inventory.LocationKind(request.PostFormValue("location_kind")),
		AddressLine1: request.PostFormValue("address_line1"), AddressLine2: request.PostFormValue("address_line2"),
		City: request.PostFormValue("city"), StateCode: request.PostFormValue("state_code"),
		PostalCode: request.PostFormValue("postal_code"), CountryCode: request.PostFormValue("country_code"),
		LicenseID: request.PostFormValue("license_id"), ContactID: request.PostFormValue("contact_id"),
	}
}
