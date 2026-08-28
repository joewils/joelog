package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/joewils/joeffl/internal/entitlements"
)

var form4473LocationPattern = regexp.MustCompile(`/app/forms-4473/([0-9a-f-]{36})`)

func TestForm4473BrowserLifecycleAndTenantIsolation(t *testing.T) {
	fixture := newMilestoneThreeBrowserFixture(t)
	cookies := []*http.Cookie{fixture.session, fixture.csrf}
	page := performRequest(t, fixture.server, http.MethodGet, "/app/forms-4473", nil, cookies)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Unapproved definition") {
		t.Fatalf("expected Form 4473 draft warning, status=%d body=%q", page.Code, page.Body.String())
	}

	withoutCSRF := performRequest(t, fixture.server, http.MethodPost, "/app/forms-4473", form4473Values(fixture), []*http.Cookie{fixture.session})
	if withoutCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected Form 4473 CSRF denial, got %d", withoutCSRF.Code)
	}

	values := form4473Values(fixture)
	values.Set("csrf_token", formToken(t, page))
	created := performRequest(t, fixture.server, http.MethodPost, "/app/forms-4473", values, cookies)
	match := form4473LocationPattern.FindStringSubmatch(created.Header().Get("Location"))
	if created.Code != http.StatusSeeOther || len(match) != 2 {
		t.Fatalf("expected Form 4473 detail redirect, status=%d location=%q body=%q", created.Code, created.Header().Get("Location"), created.Body.String())
	}
	formPath := match[0]
	detail := performRequest(t, fixture.server, http.MethodGet, formPath, nil, cookies)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "SN-M3-001") || !strings.Contains(detail.Body.String(), "SN-M3-002") || !strings.Contains(detail.Body.String(), "PMF") {
		t.Fatalf("expected two-firearm draft snapshot, status=%d body=%q", detail.Code, detail.Body.String())
	}

	tooEarly := performRequest(t, fixture.server, http.MethodPost, formPath+"/finalization", url.Values{
		"csrf_token": {formToken(t, detail)}, "signer_name": {"M3 Owner"},
	}, cookies)
	if tooEarly.Code != http.StatusConflict || !strings.Contains(tooEarly.Body.String(), "lifecycle transition is invalid") {
		t.Fatalf("expected lifecycle-order rejection, status=%d body=%q", tooEarly.Code, tooEarly.Body.String())
	}

	detail = performRequest(t, fixture.server, http.MethodGet, formPath, nil, cookies)
	certified := performRequest(t, fixture.server, http.MethodPost, formPath+"/transferee-certification", url.Values{
		"csrf_token": {formToken(t, detail)}, "signer_name": {"Taylor Example"},
	}, cookies)
	if certified.Code != http.StatusSeeOther {
		t.Fatalf("expected transferee certification, status=%d body=%q", certified.Code, certified.Body.String())
	}
	detail = performRequest(t, fixture.server, http.MethodGet, formPath, nil, cookies)
	nics := performRequest(t, fixture.server, http.MethodPost, formPath+"/nics", url.Values{
		"csrf_token": {formToken(t, detail)}, "status": {"proceed"}, "transaction_number": {"NICS-WEB-001"},
		"contacted_at": {"2026-08-27"}, "response_at": {"2026-08-27"},
	}, cookies)
	if nics.Code != http.StatusSeeOther {
		t.Fatalf("expected NICS event, status=%d body=%q", nics.Code, nics.Body.String())
	}
	detail = performRequest(t, fixture.server, http.MethodGet, formPath, nil, cookies)
	finalized := performRequest(t, fixture.server, http.MethodPost, formPath+"/finalization", url.Values{
		"csrf_token": {formToken(t, detail)}, "signer_name": {"M3 Owner"},
	}, cookies)
	if finalized.Code != http.StatusSeeOther {
		t.Fatalf("expected finalization, status=%d body=%q", finalized.Code, finalized.Body.String())
	}

	detail = performRequest(t, fixture.server, http.MethodGet, formPath, nil, cookies)
	correction := form4473Values(fixture)
	correction.Set("csrf_token", formToken(t, detail))
	correction.Set("address", "200 Corrected Avenue")
	correction.Set("reason", "Corrected address from source identification")
	correction.Set("signer_name", "M3 Owner")
	corrected := performRequest(t, fixture.server, http.MethodPost, formPath+"/corrections", correction, cookies)
	if corrected.Code != http.StatusSeeOther {
		t.Fatalf("expected immutable correction, status=%d body=%q", corrected.Code, corrected.Body.String())
	}
	detail = performRequest(t, fixture.server, http.MethodGet, formPath, nil, cookies)
	if !strings.Contains(detail.Body.String(), "Version 2") || !strings.Contains(detail.Body.String(), "200 Corrected Avenue") || !strings.Contains(detail.Body.String(), "NICS-WEB-001") {
		t.Fatalf("expected corrected finalized record, status=%d body=%q", detail.Code, detail.Body.String())
	}

	otherSession, otherCSRF := registerBrowserUser(t, fixture.server, "other-4473@example.com", "Other Owner")
	createBrowserOrganization(t, fixture.server, otherSession, otherCSRF, "Other FFL", "other-4473-ffl")
	otherTenant := performRequest(t, fixture.server, http.MethodGet, formPath, nil, []*http.Cookie{otherSession, otherCSRF})
	if otherTenant.Code != http.StatusNotFound || strings.Contains(otherTenant.Body.String(), "Taylor Example") {
		t.Fatalf("expected cross-tenant Form 4473 denial, status=%d body=%q", otherTenant.Code, otherTenant.Body.String())
	}
}

func TestForm4473GuestRoleDenied(t *testing.T) {
	server := authenticatedTestServer(t, false)
	ownerSession, ownerCSRF := registerBrowserUser(t, server, "form-owner@example.com", "Form Owner")
	createBrowserOrganization(t, server, ownerSession, ownerCSRF, "Form FFL", "form-ffl")
	setBrowserOrganizationPlan(t, server, "form-ffl", entitlements.PlanCollectorPlus)
	ownerCookies := []*http.Cookie{ownerSession, ownerCSRF}
	dashboard := performRequest(t, server, http.MethodGet, "/app", nil, ownerCookies)
	organizationMatch := teamLinkPattern.FindStringSubmatch(dashboard.Body.String())
	if len(organizationMatch) != 2 {
		t.Fatalf("expected organization team link, body=%q", dashboard.Body.String())
	}
	teamPath := "/organizations/" + organizationMatch[1] + "/members"
	teamPage := performRequest(t, server, http.MethodGet, teamPath, nil, ownerCookies)
	invitation := performRequest(t, server, http.MethodPost, "/organizations/"+organizationMatch[1]+"/invitations", url.Values{
		"csrf_token": {formToken(t, teamPage)}, "email": {"form-guest@example.com"}, "role": {"guest"},
	}, ownerCookies)
	inviteMatch := inviteLinkPattern.FindStringSubmatch(invitation.Body.String())
	if invitation.Code != http.StatusCreated || len(inviteMatch) != 2 {
		t.Fatalf("expected guest invitation, status=%d body=%q", invitation.Code, invitation.Body.String())
	}

	guestSession, guestCSRF := registerBrowserUser(t, server, "form-guest@example.com", "Form Guest")
	guestCookies := []*http.Cookie{guestSession, guestCSRF}
	invitationPath := "/invitations/" + inviteMatch[1]
	invitationPage := performRequest(t, server, http.MethodGet, invitationPath, nil, guestCookies)
	accepted := performRequest(t, server, http.MethodPost, invitationPath+"/accept", url.Values{
		"csrf_token": {formToken(t, invitationPage)},
	}, guestCookies)
	if accepted.Code != http.StatusSeeOther {
		t.Fatalf("expected guest invitation acceptance, status=%d body=%q", accepted.Code, accepted.Body.String())
	}
	denied := performRequest(t, server, http.MethodGet, "/app/forms-4473", nil, guestCookies)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("expected Form 4473 guest denial, status=%d body=%q", denied.Code, denied.Body.String())
	}
}

func form4473Values(fixture milestoneThreeBrowserFixture) url.Values {
	values := url.Values{
		"transaction_number": {"WEB-4473-001"}, "firearm_id": fixture.recordIDs, "pmf_" + fixture.recordIDs[1]: {"1"},
		"full_name": {"Taylor Example"}, "address": {"100 Main Street"}, "city": {"Austin"}, "state": {"TX"}, "postal_code": {"78701"},
		"county": {"Travis"}, "residence_in_city_limits": {"yes"}, "birth_date": {"1990-01-02"}, "birth_place": {"Texas"},
		"sex": {"non-binary"}, "height": {"5 ft 8 in"}, "weight": {"160 lb"}, "citizenship": {"United States"},
		"social_security_number": {"111-22-3333"}, "ethnicity": {"Not Hispanic or Latino"}, "race": {"Declined"},
		"transfer_date": {"2026-08-27"}, "transaction_type": {"sale"}, "license_id": {fixture.licenseID},
	}
	for _, questionID := range []string{"21.a", "21.b", "21.c", "21.d", "21.e", "21.f", "21.g", "21.h", "21.i", "21.j", "21.k", "21.l", "21.m", "21.n.1", "21.n.2"} {
		values.Set("answer_"+questionID, "no")
	}
	values.Set("answer_21.a", "yes")
	return values
}
