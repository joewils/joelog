package entitlements

import "time"

type Plan string

const (
	PlanStarter       Plan = "starter"
	PlanCollector     Plan = "collector"
	PlanCollectorPlus Plan = "collector_plus"

	// Disabled for beta (0 means unlimited); restore to 25 before general availability.
	StarterLifetimeFirearmLimit int64 = 0
	CollectorDocumentBytes      int64 = 250 << 20
	CollectorPlusDocumentBytes  int64 = 10 << 30
)

type Entitlements struct {
	Plan                  Plan
	LifetimeFirearmLimit  int64
	DocumentByteLimit     int64
	CanUploadDocuments    bool
	CanGeneratePDFReports bool
	CanCollaborate        bool
	CanViewAuditHistory   bool
}

func ForPlan(plan Plan) Entitlements {
	switch plan {
	case PlanCollector:
		return Entitlements{
			Plan: plan, DocumentByteLimit: CollectorDocumentBytes,
			CanUploadDocuments: true, CanGeneratePDFReports: true,
		}
	case PlanCollectorPlus:
		return Entitlements{
			Plan: plan, DocumentByteLimit: CollectorPlusDocumentBytes,
			CanUploadDocuments: true, CanGeneratePDFReports: true,
			CanCollaborate: true, CanViewAuditHistory: true,
		}
	default:
		return Entitlements{Plan: PlanStarter, LifetimeFirearmLimit: StarterLifetimeFirearmLimit}
	}
}

func EffectivePlan(plan Plan, status, currentPeriodEnd string, now time.Time) Plan {
	if plan != PlanStarter && plan != PlanCollector && plan != PlanCollectorPlus {
		return PlanStarter
	}
	switch status {
	case "active", "past_due", "grace_period":
		return plan
	case "canceled":
		periodEnd, err := time.Parse(time.RFC3339Nano, currentPeriodEnd)
		if err == nil && periodEnd.After(now.UTC()) {
			return plan
		}
	}
	return PlanStarter
}
