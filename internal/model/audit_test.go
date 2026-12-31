package model

import (
	"slices"
	"testing"
)

func TestAuditCatalogIsComplete(t *testing.T) {
	codes := []string{
		AuditLogin, AuditLoginFailed, AuditLoginLimited, AuditLogout, AuditNewKey, AuditLoginBreakGlass, AuditSSOProviderSave,
		AuditSSOProviderDelete, AuditSSOSettings, AuditUserSSOLink, AuditAlertAck, AuditRuleSave, AuditRuleDelete,
		AuditMaintCreate, AuditMaintUpdate, AuditMaintEnd, AuditMaintDelete,
		AuditDeviceUpdate, AuditDeviceDelete, AuditTopoRebuild, AuditTopoSetRoots,
		AuditDiscoveryStart, AuditCredCreate, AuditCredDelete,
		AuditUserCreate, AuditUserUpdate, AuditUserDisable, AuditUserEnable,
		AuditUserDelete, AuditUserPwReset, AuditUserPwChange,
		AuditEventSourceDecide, AuditAlertClose,
		AuditConfigBackup, AuditConfigToggle, AuditConfigViewRaw, AuditConfigHostKeyNew,
		AuditConfigRemask, AuditConfigRemaskAsk,
		AuditNotifyChannelSave, AuditNotifyChannelDelete,
		AuditNotifyRouteSave, AuditNotifyRouteDelete, AuditNotifyTest,
		AuditReportSave, AuditReportDelete, AuditReportRun, AuditReportRunDelete,
		AuditReportExport,
		AuditPushTemplateSave, AuditPushTemplateDelete, AuditPushPlan,
		AuditPushApply, AuditPushCancel, AuditPushDelete,
		AuditSLASave, AuditSLADelete, AuditSLAEvaluate, AuditSLAExport,
		AuditCompliancePolicySave, AuditCompliancePolicyDelete, AuditComplianceEvaluate,
		AuditComplianceWaiverGrant, AuditComplianceWaiverRevoke, AuditComplianceExport,
		AuditComplianceProbe, AuditFlowExporterDecide,
		AuditServerStart, AuditServerLost, AuditServerBack,
	}
	for _, c := range codes {
		info, ok := LookupAuditAction(c)
		if !ok {
			t.Errorf("action %q has a constant but no catalog entry", c)
			continue
		}
		if info.Label == "" || info.Label == c {
			t.Errorf("action %q has no human label", c)
		}
		if !KnownAuditCategory(info.Category) {
			t.Errorf("action %q has category %q, which no entry claims", c, info.Category)
		}
	}
	if got := len(AuditCatalog()); got != len(codes) {
		t.Errorf("catalog has %d entries, constants list %d: one side was not updated", got, len(codes))
	}
}

// An unknown code must survive to the reader. A row written by a newer build, or by
// hand against the database, is exactly the row an investigation cares about, so the
// catalog degrades to showing the raw code rather than dropping it.
func TestUnknownAuditActionStillReadable(t *testing.T) {
	info, ok := LookupAuditAction("something.new")
	if ok {
		t.Fatal("expected something.new to be unknown")
	}
	if info.Code != "something.new" || info.Label != "something.new" {
		t.Errorf("unknown action lost its code: %+v", info)
	}
	if info.Category != "other" {
		t.Errorf("unknown action category = %q, want other", info.Category)
	}
	if KnownAuditAction("something.new") {
		t.Error("KnownAuditAction accepted a code outside the catalog")
	}
}

func TestAuditCatalogLabelsAreUnique(t *testing.T) {
	seen := map[string]string{}
	for _, a := range AuditCatalog() {
		if prev, dup := seen[a.Label]; dup {
			t.Errorf("actions %q and %q share the label %q; a reader cannot tell them apart",
				prev, a.Code, a.Label)
		}
		seen[a.Label] = a.Code
	}
}

// The product's own thesis is that suppression must be accountable. These are the
// actions that can stop a fault being reported, and each one must be marked as such
// so the audit view can answer "why was it quiet?" without the reader knowing the
// product's internals.
func TestSilencingActionsAreMarked(t *testing.T) {
	mustSilence := []string{
		AuditMaintCreate, AuditMaintUpdate, AuditRuleDelete, AuditDeviceDelete,
		// Deciding to ignore an event sender discards everything that address says.
		// That is suppression, whatever it is filed under, and a reader asking why a
		// night was quiet must find it beside the maintenance windows.
		AuditEventSourceDecide,
		AuditConfigToggle, AuditConfigHostKeyNew,
		// Closing an alert by hand removes it from the list with nothing to
		// contradict it, which is the only way an event rule that clears manually
		// ever ends.
		AuditAlertClose,
	}
	for _, c := range mustSilence {
		info, _ := LookupAuditAction(c)
		if !info.Silences {
			t.Errorf("%q can reduce what the product reports but is not marked Silences", c)
		}
	}

	// Ending or deleting a window restores reporting; marking those as silencing would
	// train the reader to ignore the flag.
	for _, c := range []string{AuditMaintEnd, AuditMaintDelete, AuditLogin, AuditAlertAck} {
		info, _ := LookupAuditAction(c)
		if info.Silences {
			t.Errorf("%q does not reduce reporting but is marked Silences", c)
		}
	}
}

func TestSecurityActionsAreMarked(t *testing.T) {
	for _, c := range []string{
		AuditLogin, AuditLoginFailed, AuditCredCreate, AuditCredDelete,
		AuditUserCreate, AuditUserUpdate, AuditUserDisable, AuditUserEnable,
		AuditUserDelete, AuditUserPwReset, AuditUserPwChange, AuditLoginBreakGlass,
		AuditSSOProviderSave, AuditSSOProviderDelete, AuditSSOSettings, AuditUserSSOLink,
		AuditLoginLimited, AuditLogout, AuditNewKey,
	} {
		info, _ := LookupAuditAction(c)
		if !info.Security {
			t.Errorf("%q concerns access or secrets but is not marked Security", c)
		}
	}
}

func TestAuditActionsIn(t *testing.T) {
	access := AuditActionsIn(AuditCatAccess)
	if len(access) != 5 {
		t.Fatalf("access category has %d actions, want 5: %v", len(access), access)
	}
	if !slices.IsSorted(access) {
		t.Errorf("access actions not sorted: %v", access)
	}
	if got := AuditActionsIn("nonsense"); got != nil {
		t.Errorf("unknown category returned %v, want nil", got)
	}
}
