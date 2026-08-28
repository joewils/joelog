package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/entitlements"
)

var auditLocationPattern = regexp.MustCompile(`/app/audits/([0-9a-f-]{36})`)
var reportDownloadPattern = regexp.MustCompile(`/app/reports/([0-9a-f-]{36})/download`)
var grantRevokePattern = regexp.MustCompile(`/app/inspector-grants/([0-9a-f-]{36})/revoke`)

type milestoneThreeBrowserFixture struct {
	server       http.Handler
	session      *http.Cookie
	csrf         *http.Cookie
	organization string
	licenseID    string
	bookID       string
	contactID    string
	recordIDs    []string
}

func TestPhysicalAuditAndReportBrowserFlow(t *testing.T) {
	fixture := newMilestoneThreeBrowserFixture(t)
	cookies := []*http.Cookie{fixture.session, fixture.csrf}

	auditsPage := performRequest(t, fixture.server, http.MethodGet, "/app/audits", nil, cookies)
	createdAudit := performRequest(t, fixture.server, http.MethodPost, "/app/audits", url.Values{
		"csrf_token": {formToken(t, auditsPage)}, "display_name": {"Quarterly count"}, "book_id": {fixture.bookID},
	}, cookies)
	auditMatch := auditLocationPattern.FindStringSubmatch(createdAudit.Header().Get("Location"))
	if createdAudit.Code != http.StatusSeeOther || len(auditMatch) != 2 {
		t.Fatalf("expected audit detail redirect, status=%d location=%q body=%q", createdAudit.Code, createdAudit.Header().Get("Location"), createdAudit.Body.String())
	}
	auditPath := "/app/audits/" + auditMatch[1]
	auditPage := performRequest(t, fixture.server, http.MethodGet, auditPath, nil, cookies)
	if auditPage.Code != http.StatusOK || !strings.Contains(auditPage.Body.String(), "SN-M3-001") || !strings.Contains(auditPage.Body.String(), "SN-M3-002") {
		t.Fatalf("expected snapshotted audit records, status=%d body=%q", auditPage.Code, auditPage.Body.String())
	}

	withoutCSRF := performRequest(t, fixture.server, http.MethodPost, auditPath+"/found", url.Values{"barcode": {fixture.recordIDs[0]}}, []*http.Cookie{fixture.session})
	if withoutCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected audit scan CSRF denial, got %d", withoutCSRF.Code)
	}
	found := performRequest(t, fixture.server, http.MethodPost, auditPath+"/found", url.Values{
		"csrf_token": {formToken(t, auditPage)}, "barcode": {fixture.recordIDs[0]},
	}, cookies)
	if found.Code != http.StatusSeeOther || found.Header().Get("Location") != auditPath {
		t.Fatalf("expected found-item redirect, status=%d body=%q", found.Code, found.Body.String())
	}

	auditPage = performRequest(t, fixture.server, http.MethodGet, auditPath, nil, cookies)
	notLocated := performRequest(t, fixture.server, http.MethodPost, auditPath+"/items/"+fixture.recordIDs[1]+"/not-located", url.Values{
		"csrf_token": {formToken(t, auditPage)}, "note": {"Back room rack checked"},
	}, cookies)
	if notLocated.Code != http.StatusSeeOther {
		t.Fatalf("expected not-located redirect, status=%d body=%q", notLocated.Code, notLocated.Body.String())
	}
	auditPage = performRequest(t, fixture.server, http.MethodGet, auditPath, nil, cookies)
	if !strings.Contains(auditPage.Body.String(), "Back room rack checked") {
		t.Fatalf("expected not-located note, got %q", auditPage.Body.String())
	}
	reset := performRequest(t, fixture.server, http.MethodPost, auditPath+"/items/"+fixture.recordIDs[1]+"/reset", url.Values{
		"csrf_token": {formToken(t, auditPage)},
	}, cookies)
	if reset.Code != http.StatusSeeOther {
		t.Fatalf("expected audit reset redirect, status=%d body=%q", reset.Code, reset.Body.String())
	}
	auditPage = performRequest(t, fixture.server, http.MethodGet, auditPath, nil, cookies)
	completed := performRequest(t, fixture.server, http.MethodPost, auditPath+"/complete", url.Values{
		"csrf_token": {formToken(t, auditPage)},
	}, cookies)
	if completed.Code != http.StatusSeeOther {
		t.Fatalf("expected audit completion redirect, status=%d body=%q", completed.Code, completed.Body.String())
	}
	completedPage := performRequest(t, fixture.server, http.MethodGet, auditPath, nil, cookies)
	if !strings.Contains(completedPage.Body.String(), ">completed</span>") || !strings.Contains(completedPage.Body.String(), "not_located") {
		t.Fatalf("expected completed audit with unresolved record marked not located, got %q", completedPage.Body.String())
	}

	reportsPage := performRequest(t, fixture.server, http.MethodGet, "/app/reports", nil, cookies)
	report := performRequest(t, fixture.server, http.MethodPost, "/app/reports", url.Values{
		"csrf_token": {formToken(t, reportsPage)}, "report_kind": {"bound_book"}, "book_id": {fixture.bookID}, "format": {"csv"},
	}, cookies)
	if report.Code != http.StatusSeeOther || report.Header().Get("Location") != "/app/reports" {
		t.Fatalf("expected report completion redirect, status=%d body=%q", report.Code, report.Body.String())
	}
	reportsPage = performRequest(t, fixture.server, http.MethodGet, "/app/reports", nil, cookies)
	downloadMatch := reportDownloadPattern.FindStringSubmatch(reportsPage.Body.String())
	if len(downloadMatch) != 2 || !strings.Contains(reportsPage.Body.String(), ">completed</td>") {
		t.Fatalf("expected completed report download, got %q", reportsPage.Body.String())
	}
	download := performRequest(t, fixture.server, http.MethodGet, downloadMatch[0], nil, cookies)
	if download.Code != http.StatusOK || !strings.HasPrefix(download.Header().Get("Content-Type"), "text/csv") || len(download.Header().Get("X-Content-SHA256")) != 64 {
		t.Fatalf("unexpected report download: status=%d content-type=%q digest=%q", download.Code, download.Header().Get("Content-Type"), download.Header().Get("X-Content-SHA256"))
	}
	if !strings.Contains(download.Body.String(), "SN-M3-001") || !strings.Contains(download.Body.String(), "SN-M3-002") {
		t.Fatalf("expected both database records in export, got %q", download.Body.String())
	}

	reportsPage = performRequest(t, fixture.server, http.MethodGet, "/app/reports", nil, cookies)
	if !strings.Contains(reportsPage.Body.String(), "Include storage location paths") {
		t.Fatalf("expected explicit collection location option, got %q", reportsPage.Body.String())
	}
	collectionReport := performRequest(t, fixture.server, http.MethodPost, "/app/reports", url.Values{
		"csrf_token": {formToken(t, reportsPage)}, "report_kind": {"collection_inventory"},
		"book_id": {fixture.bookID}, "format": {"csv"},
	}, cookies)
	if collectionReport.Code != http.StatusSeeOther || collectionReport.Header().Get("Location") != "/app/reports" {
		t.Fatalf("expected collection report completion redirect, status=%d body=%q", collectionReport.Code, collectionReport.Body.String())
	}
	reportsPage = performRequest(t, fixture.server, http.MethodGet, "/app/reports", nil, cookies)
	collectionMatch := reportDownloadPattern.FindStringSubmatch(reportsPage.Body.String())
	if len(collectionMatch) != 2 || !strings.Contains(reportsPage.Body.String(), "collection_inventory") {
		t.Fatalf("expected completed collection report, got %q", reportsPage.Body.String())
	}
	collectionDownload := performRequest(t, fixture.server, http.MethodGet, collectionMatch[0], nil, cookies)
	if collectionDownload.Code != http.StatusOK || !strings.Contains(collectionDownload.Body.String(), "legal_status") || strings.Contains(collectionDownload.Body.String(), "location_path") {
		t.Fatalf("unexpected default collection report: status=%d body=%q", collectionDownload.Code, collectionDownload.Body.String())
	}
}

func TestInspectorInvitationGrantAndRevocationBrowserFlow(t *testing.T) {
	fixture := newMilestoneThreeBrowserFixture(t)
	ownerCookies := []*http.Cookie{fixture.session, fixture.csrf}
	secondBookID := createBrowserBook(t, &fixture, "Long Guns 2026", "long_gun")
	ungrantedRecordID := acquireBrowserRecord(t, &fixture, secondBookID, "SN-NOT-GRANTED")

	teamPage := performRequest(t, fixture.server, http.MethodGet, "/organizations/"+fixture.organization+"/members", nil, ownerCookies)
	invitation := performRequest(t, fixture.server, http.MethodPost, "/organizations/"+fixture.organization+"/invitations", url.Values{
		"csrf_token": {formToken(t, teamPage)}, "email": {"inspector@example.com"}, "role": {"inspector"},
	}, ownerCookies)
	inviteMatch := inviteLinkPattern.FindStringSubmatch(invitation.Body.String())
	if invitation.Code != http.StatusCreated || len(inviteMatch) != 2 {
		t.Fatalf("expected inspector invitation, status=%d body=%q", invitation.Code, invitation.Body.String())
	}

	inspectorSession, inspectorCSRF := registerBrowserUser(t, fixture.server, "inspector@example.com", "Casey Inspector")
	inspectorCookies := []*http.Cookie{inspectorSession, inspectorCSRF}
	invitationPath := "/invitations/" + inviteMatch[1]
	invitationPage := performRequest(t, fixture.server, http.MethodGet, invitationPath, nil, inspectorCookies)
	accepted := performRequest(t, fixture.server, http.MethodPost, invitationPath+"/accept", url.Values{
		"csrf_token": {formToken(t, invitationPage)},
	}, inspectorCookies)
	if accepted.Code != http.StatusSeeOther || accepted.Header().Get("Location") != "/app" {
		t.Fatalf("expected inspector acceptance, status=%d body=%q", accepted.Code, accepted.Body.String())
	}
	inspectorDashboard := performRequest(t, fixture.server, http.MethodGet, "/app", nil, inspectorCookies)
	if inspectorDashboard.Code != http.StatusSeeOther || inspectorDashboard.Header().Get("Location") != "/app/inspection" {
		t.Fatalf("expected inspector-mode redirect, status=%d location=%q", inspectorDashboard.Code, inspectorDashboard.Header().Get("Location"))
	}

	reportsPage := performRequest(t, fixture.server, http.MethodGet, "/app/reports", nil, ownerCookies)
	inspectorID := optionValue(t, reportsPage.Body.String(), "Casey Inspector")
	grant := performRequest(t, fixture.server, http.MethodPost, "/app/inspector-grants", url.Values{
		"csrf_token": {formToken(t, reportsPage)}, "inspector_user_id": {inspectorID}, "book_id": {fixture.bookID}, "duration_hours": {"8"},
	}, ownerCookies)
	if grant.Code != http.StatusSeeOther || grant.Header().Get("Location") != "/app/reports" {
		t.Fatalf("expected inspector grant redirect, status=%d body=%q", grant.Code, grant.Body.String())
	}

	inspection := performRequest(t, fixture.server, http.MethodGet, "/app/inspection?scan=SN-M3-001", nil, inspectorCookies)
	if inspection.Code != http.StatusOK || !strings.Contains(inspection.Body.String(), "Record found") || !strings.Contains(inspection.Body.String(), "SN-M3-001") {
		t.Fatalf("expected granted inspector record, status=%d body=%q", inspection.Code, inspection.Body.String())
	}
	if strings.Contains(inspection.Body.String(), "SN-NOT-GRANTED") || strings.Contains(inspection.Body.String(), ungrantedRecordID) {
		t.Fatalf("inspection leaked an ungranted book record: %q", inspection.Body.String())
	}
	writeDenied := performRequest(t, fixture.server, http.MethodPost, "/app/reports", url.Values{
		"csrf_token": {inspectorCSRF.Value}, "report_kind": {"bound_book"}, "book_id": {fixture.bookID}, "format": {"csv"},
	}, inspectorCookies)
	if writeDenied.Code != http.StatusForbidden {
		t.Fatalf("expected inspector report-write denial, got status=%d body=%q", writeDenied.Code, writeDenied.Body.String())
	}
	auditsDenied := performRequest(t, fixture.server, http.MethodGet, "/app/audits", nil, inspectorCookies)
	if auditsDenied.Code != http.StatusForbidden {
		t.Fatalf("expected inspector internal-audit denial, got status=%d body=%q", auditsDenied.Code, auditsDenied.Body.String())
	}

	reportsPage = performRequest(t, fixture.server, http.MethodGet, "/app/reports", nil, ownerCookies)
	grantMatch := grantRevokePattern.FindStringSubmatch(reportsPage.Body.String())
	if len(grantMatch) != 2 {
		t.Fatalf("expected revocable inspector grant, got %q", reportsPage.Body.String())
	}
	revoked := performRequest(t, fixture.server, http.MethodPost, grantMatch[0], url.Values{
		"csrf_token": {formToken(t, reportsPage)},
	}, ownerCookies)
	if revoked.Code != http.StatusSeeOther {
		t.Fatalf("expected grant revocation, status=%d body=%q", revoked.Code, revoked.Body.String())
	}
	afterRevocation := performRequest(t, fixture.server, http.MethodGet, "/app/inspection", nil, inspectorCookies)
	if afterRevocation.Code != http.StatusOK || !strings.Contains(afterRevocation.Body.String(), "no active inspector grant") || strings.Contains(afterRevocation.Body.String(), "SN-M3-001") {
		t.Fatalf("expected immediate grant revocation, status=%d body=%q", afterRevocation.Code, afterRevocation.Body.String())
	}
}

func TestMilestoneThreeMutationsRequireCSRF(t *testing.T) {
	fixture := newMilestoneThreeBrowserFixture(t)
	resourceID := "018f47f0-7b5a-7c36-a9a1-ec295b719310"
	for _, path := range []string{
		"/app/audits",
		"/app/audits/" + resourceID + "/complete",
		"/app/reports",
		"/app/inspector-grants",
		"/app/inspector-grants/" + resourceID + "/revoke",
	} {
		t.Run(path, func(t *testing.T) {
			response := performRequest(t, fixture.server, http.MethodPost, path, nil, []*http.Cookie{fixture.session})
			if response.Code != http.StatusForbidden {
				t.Fatalf("expected CSRF rejection for %s, got %d", path, response.Code)
			}
		})
	}
}

func newMilestoneThreeBrowserFixture(t *testing.T) milestoneThreeBrowserFixture {
	t.Helper()
	fixture := milestoneThreeBrowserFixture{server: authenticatedTestServer(t, false)}
	fixture.session, fixture.csrf = registerBrowserUser(t, fixture.server, "m3-owner@example.com", "M3 Owner")
	createBrowserOrganization(t, fixture.server, fixture.session, fixture.csrf, "M3 FFL", "m3-ffl")
	setBrowserOrganizationPlan(t, fixture.server, "m3-ffl", entitlements.PlanCollectorPlus)
	cookies := []*http.Cookie{fixture.session, fixture.csrf}
	dashboard := performRequest(t, fixture.server, http.MethodGet, "/app", nil, cookies)
	teamMatch := teamLinkPattern.FindStringSubmatch(dashboard.Body.String())
	if len(teamMatch) != 2 {
		t.Fatalf("expected organization team link, got %q", dashboard.Body.String())
	}
	fixture.organization = teamMatch[1]

	booksPage := performRequest(t, fixture.server, http.MethodGet, "/app/books", nil, cookies)
	createdLicense := performRequest(t, fixture.server, http.MethodPost, "/app/licenses", url.Values{
		"csrf_token": {formToken(t, booksPage)}, "display_name": {"Main Dealer License"}, "license_type": {"dealer"},
		"license_number": {"1-23-456-78-9a-12345"}, "expiration_date": {"2028-08-01"}, "state_code": {"TX"},
	}, cookies)
	if createdLicense.Code != http.StatusSeeOther {
		t.Fatalf("create M3 license: status=%d body=%q", createdLicense.Code, createdLicense.Body.String())
	}
	booksPage = performRequest(t, fixture.server, http.MethodGet, "/app/books", nil, cookies)
	fixture.licenseID = optionValue(t, booksPage.Body.String(), "Main Dealer License")
	fixture.bookID = createBrowserBook(t, &fixture, "Handguns 2026", "handgun")

	contactsPage := performRequest(t, fixture.server, http.MethodGet, "/app/contacts", nil, cookies)
	createdContact := performRequest(t, fixture.server, http.MethodPost, "/app/contacts", url.Values{
		"csrf_token": {formToken(t, contactsPage)}, "contact_type": {"business"}, "display_name": {"Acme Transfers"},
		"ffl_number": {"1-23-ACME"}, "ffl_expiration_date": {time.Now().AddDate(0, 1, 0).Format("2006-01-02")},
		"address_line1": {"100 Transfer Street"}, "city": {"Austin"}, "state_code": {"TX"}, "postal_code": {"78701"}, "country_code": {"US"},
	}, cookies)
	if createdContact.Code != http.StatusSeeOther {
		t.Fatalf("create M3 contact: status=%d body=%q", createdContact.Code, createdContact.Body.String())
	}
	inventoryPage := performRequest(t, fixture.server, http.MethodGet, "/app/inventory", nil, cookies)
	fixture.contactID = optionValue(t, inventoryPage.Body.String(), "Acme Transfers")
	fixture.recordIDs = []string{
		acquireBrowserRecord(t, &fixture, fixture.bookID, "SN-M3-001"),
		acquireBrowserRecord(t, &fixture, fixture.bookID, "SN-M3-002"),
	}
	return fixture
}

func createBrowserBook(t *testing.T, fixture *milestoneThreeBrowserFixture, displayName, category string) string {
	t.Helper()
	cookies := []*http.Cookie{fixture.session, fixture.csrf}
	page := performRequest(t, fixture.server, http.MethodGet, "/app/books", nil, cookies)
	created := performRequest(t, fixture.server, http.MethodPost, "/app/books", url.Values{
		"csrf_token": {formToken(t, page)}, "license_id": {fixture.licenseID}, "display_name": {displayName}, "category": {category},
	}, cookies)
	if created.Code != http.StatusSeeOther {
		t.Fatalf("create browser book %q: status=%d body=%q", displayName, created.Code, created.Body.String())
	}
	inventoryPage := performRequest(t, fixture.server, http.MethodGet, "/app/inventory", nil, cookies)
	return optionValue(t, inventoryPage.Body.String(), displayName)
}

func acquireBrowserRecord(t *testing.T, fixture *milestoneThreeBrowserFixture, bookID, serialNumber string) string {
	t.Helper()
	cookies := []*http.Cookie{fixture.session, fixture.csrf}
	page := performRequest(t, fixture.server, http.MethodGet, "/app/inventory", nil, cookies)
	acquired := performRequest(t, fixture.server, http.MethodPost, "/app/inventory/acquisitions", url.Values{
		"csrf_token": {formToken(t, page)}, "book_id": {bookID}, "serial_number": {serialNumber},
		"manufacturer": {"Ruger"}, "model": {"Mark IV"}, "caliber": {".22 LR"}, "firearm_type": {"Pistol"},
		"acquisition_date": {time.Now().UTC().Format("2006-01-02")}, "acquisition_contact_id": {fixture.contactID},
	}, cookies)
	match := inventoryRecordLocationPattern.FindStringSubmatch(acquired.Header().Get("Location"))
	if acquired.Code != http.StatusSeeOther || len(match) != 2 {
		t.Fatalf("acquire browser record %q: status=%d location=%q body=%q", serialNumber, acquired.Code, acquired.Header().Get("Location"), acquired.Body.String())
	}
	return match[1]
}

func optionValue(t *testing.T, body, displayName string) string {
	t.Helper()
	pattern := regexp.MustCompile(`<option value="([0-9a-f-]{36})">` + regexp.QuoteMeta(displayName) + `</option>`)
	match := pattern.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("expected option %q in %q", displayName, body)
	}
	return match[1]
}
