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
