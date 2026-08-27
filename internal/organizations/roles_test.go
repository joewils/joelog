package organizations

import "testing"

func TestInspectorRoleIsInvitableReadOnlyAndRemovable(t *testing.T) {
	if !validInviteRole(RoleInspector) {
		t.Fatal("expected inspector to be an invitation role")
	}
	if RoleInspector.CanWriteInventory() || RoleInspector.CanManageMembers() {
		t.Fatal("expected inspector to remain read-only")
	}
	if !RoleOwner.CanRemove(RoleInspector) || !RoleAdmin.CanRemove(RoleInspector) {
		t.Fatal("expected owners and administrators to remove inspectors")
	}
	if RoleInspector.CanRemove(RoleGuest) {
		t.Fatal("expected inspector to have no member-removal permission")
	}
}

func TestLocationAndPossessionCapabilities(t *testing.T) {
	if !RoleOwner.CanManageLocations() || !RoleAdmin.CanManageLocations() || RoleCollaborator.CanManageLocations() {
		t.Fatal("expected only owners and administrators to manage locations")
	}
	if !RoleCollaborator.CanViewLocations() || !RoleCollaborator.CanMoveInventory() || RoleGuest.CanViewLocations() || RoleInspector.CanViewLocations() {
		t.Fatal("expected collaborators to move inventory while guests and inspectors cannot view locations")
	}
	if !RoleOwner.CanReportPossessionIncident() || !RoleAdmin.CanReportPossessionIncident() || RoleCollaborator.CanReportPossessionIncident() {
		t.Fatal("expected only owners and administrators to report possession incidents")
	}
}
