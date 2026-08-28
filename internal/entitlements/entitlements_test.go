package entitlements

import (
	"testing"
	"time"
)

func TestPlanEntitlements(t *testing.T) {
	starter := ForPlan(PlanStarter)
	if starter.LifetimeFirearmLimit != 25 || starter.CanUploadDocuments || starter.CanCollaborate {
		t.Fatalf("unexpected Starter entitlements: %#v", starter)
	}
	collector := ForPlan(PlanCollector)
	if collector.DocumentByteLimit != 250<<20 || !collector.CanUploadDocuments || !collector.CanGeneratePDFReports || collector.CanCollaborate {
		t.Fatalf("unexpected Collector entitlements: %#v", collector)
	}
	plus := ForPlan(PlanCollectorPlus)
	if plus.DocumentByteLimit != 10<<30 || !plus.CanCollaborate || !plus.CanViewAuditHistory {
		t.Fatalf("unexpected Collector Plus entitlements: %#v", plus)
	}
}

func TestEffectivePlanLifecycle(t *testing.T) {
	now := time.Date(2026, time.August, 28, 12, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour).Format(time.RFC3339Nano)
	past := now.Add(-time.Hour).Format(time.RFC3339Nano)

	tests := []struct {
		name, status, periodEnd string
		want                    Plan
	}{
		{name: "active", status: "active", want: PlanCollectorPlus},
		{name: "grace", status: "grace_period", want: PlanCollectorPlus},
		{name: "past due", status: "past_due", want: PlanCollectorPlus},
		{name: "canceled before period end", status: "canceled", periodEnd: future, want: PlanCollectorPlus},
		{name: "canceled after period end", status: "canceled", periodEnd: past, want: PlanStarter},
		{name: "expired", status: "expired", want: PlanStarter},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := EffectivePlan(PlanCollectorPlus, test.status, test.periodEnd, now); got != test.want {
				t.Fatalf("EffectivePlan()=%q, want %q", got, test.want)
			}
		})
	}
}
