package organizations

type Role string

const (
	RoleOwner        Role = "owner"
	RoleAdmin        Role = "admin"
	RoleCollaborator Role = "collaborator"
	RoleGuest        Role = "guest"
	RoleInspector    Role = "inspector"
)

func (role Role) CanManageMembers() bool {
	return role == RoleOwner || role == RoleAdmin
}

func (role Role) CanWriteInventory() bool {
	return role == RoleOwner || role == RoleAdmin || role == RoleCollaborator
}

func (role Role) CanViewLocations() bool {
	return role == RoleOwner || role == RoleAdmin || role == RoleCollaborator
}

func (role Role) CanManageLocations() bool {
	return role == RoleOwner || role == RoleAdmin
}

func (role Role) CanMoveInventory() bool {
	return role.CanWriteInventory()
}

func (role Role) CanReportPossessionIncident() bool {
	return role == RoleOwner || role == RoleAdmin
}

func (role Role) CanRemove(target Role) bool {
	if target == RoleOwner {
		return false
	}
	if role == RoleOwner {
		return true
	}
	return role == RoleAdmin && (target == RoleCollaborator || target == RoleGuest || target == RoleInspector)
}

func validInviteRole(role Role) bool {
	return role == RoleAdmin || role == RoleCollaborator || role == RoleGuest || role == RoleInspector
}
