package model

import "sort"

// Audit action codes. Every privileged action the product records names itself with
// one of these constants rather than a string literal at the call site.
//
// The reason is the audit log's only real failure mode. A trail is read long after it
// is written, usually by someone who was not there, and it is useless if the reader
// cannot tell what a row means. A literal typed at the call site has no definition
// anywhere: "maintenance.end" and "maintenance.ended" are both plausible, both compile,
// and the difference only surfaces when a filter silently returns nothing and the
// reader concludes — wrongly — that nobody silenced anything that night. Naming the
// action in one place makes the vocabulary closed, so a filter that returns nothing
// means nothing happened.
const (
	AuditLogin       = "auth.login"
	AuditLoginFailed = "auth.login.failed"
	// AuditLoginLimited stands for many failures: that there are too many, and then how many
	// more there have been. See store.SignInFailed.
	AuditLoginLimited = "auth.login.limited"
	AuditLogout       = "auth.logout"

	// AuditLoginBreakGlass is a password accepted while single sign-on is required.
	AuditLoginBreakGlass   = "auth.login.break_glass"
	AuditSSOProviderSave   = "sso.provider.save"
	AuditSSOProviderDelete = "sso.provider.delete"
	AuditSSOSettings       = "sso.settings"
	AuditUserSSOLink       = "user.sso_link"

	AuditAlertAck       = "alert.ack"
	AuditAlertClose     = "alert.close"
	AuditRuleSave       = "alert_rule.save"
	AuditRuleDelete     = "alert_rule.delete"
	AuditMaintCreate    = "maintenance.create"
	AuditMaintUpdate    = "maintenance.update"
	AuditMaintEnd       = "maintenance.end"
	AuditMaintDelete    = "maintenance.delete"
	AuditDeviceUpdate   = "device.update"
	AuditDeviceDelete   = "device.delete"
	AuditTopoRebuild    = "topology.rebuild"
	AuditTopoSetRoots   = "topology.set_roots"
	AuditDiscoveryStart = "discovery.create"
	AuditCredCreate     = "credential.create"
	AuditCredDelete     = "credential.delete"
	// AuditNewKey is a start with VANTAGE_NEW_KEY that replaced the key in use.
	AuditNewKey       = "credential.new_key"
	AuditUserCreate   = "user.create"
	AuditUserUpdate   = "user.update"
	AuditUserDisable  = "user.disable"
	AuditUserEnable   = "user.enable"
	AuditUserDelete   = "user.delete"
	AuditUserPwReset  = "user.password_reset"
	AuditUserPwChange = "user.password_change"

	// AuditEventSourceDecide records adopting an unknown event sender onto a device,
	// or deciding to ignore it. Ignoring is the one that matters: it stops the
	// product storing anything that address says, which is suppression by another
	// name and belongs in the same part of the trail.
	AuditEventSourceDecide = "event_source.decide"
	// The same decision about a sender of flow data, and the sampling rate its figures are
	// multiplied by.
	AuditFlowExporterDecide = "flow_exporter.decide"

	AuditConfigBackup     = "config.backup"
	AuditConfigToggle     = "config.toggle"
	AuditConfigViewRaw    = "config.view_raw"
	AuditConfigHostKeyNew = "config.host_key_forget"
	AuditConfigRemask     = "config.remask"
	AuditConfigRemaskAsk  = "config.remask_request"

	// Notification channels and routes. All five are recorded because every one of
	// them changes who finds out that the estate is broken -- which is the same power
	// as suppression, exercised from the other end.
	AuditNotifyChannelSave   = "notify.channel.save"
	AuditNotifyChannelDelete = "notify.channel.delete"
	AuditNotifyRouteSave     = "notify.route.save"
	AuditNotifyRouteDelete   = "notify.route.delete"
	AuditNotifyTest          = "notify.test"

	// Reporting. A report is evidence: the figures in it get quoted in contracts and
	// at reviews, so who produced one, with what scope, and who took a copy out of the
	// product are all questions somebody will eventually ask.
	AuditReportSave      = "report.save"
	AuditReportDelete    = "report.delete"
	AuditReportRun       = "report.run"
	AuditReportRunDelete = "report.run.delete"
	AuditReportExport    = "report.export"

	// Service levels. Separate from reporting because the two answer different
	// questions and an investigation into "why did this month look fine" starts here.
	AuditSLASave     = "sla.save"
	AuditSLADelete   = "sla.delete"
	AuditSLAEvaluate = "sla.evaluate"
	AuditSLAExport   = "sla.export"

	// Configuration push. The only actions in this product that CHANGE the network,
	// and so the only ones whose audit rows are the record of an event rather than of
	// a decision about one. Every stage is recorded separately on purpose: who asked
	// for a change, who approved it, and who stopped it are three different facts, and
	// an investigation of an outage needs all three with their own timestamps.
	AuditPushTemplateSave   = "push.template.save"
	AuditPushTemplateDelete = "push.template.delete"
	AuditPushPlan           = "push.plan"
	AuditPushApply          = "push.apply"
	AuditPushCancel         = "push.cancel"
	AuditPushDelete         = "push.delete"

	// Compliance. A policy is the product's definition of "configured correctly", and
	// a waiver is a decision that a known violation is acceptable for a while; both
	// change what a compliance figure means without changing a single device, so both
	// are recorded with who and why.
	AuditCompliancePolicySave   = "compliance.policy.save"
	AuditCompliancePolicyDelete = "compliance.policy.delete"
	AuditComplianceEvaluate     = "compliance.evaluate"
	AuditComplianceWaiverGrant  = "compliance.waiver.grant"
	AuditComplianceWaiverRevoke = "compliance.waiver.revoke"
	AuditComplianceExport       = "compliance.export"
	AuditComplianceProbe        = "compliance.probe"

	// The servers this product itself runs on, recorded by the product. While one is gone,
	// some of what is monitored may not have been, and this says from when to when.
	AuditServerStart = "server.start"
	AuditServerLost  = "server.lost"
	AuditServerBack  = "server.back"
)

// Audit categories group actions the way an operator asks for them.
const (
	AuditCatAccess      = "access"
	AuditCatDevices     = "devices"
	AuditCatAlerting    = "alerting"
	AuditCatSuppression = "suppression"
	AuditCatTopology    = "topology"
	AuditCatDiscovery   = "discovery"
	AuditCatCredentials = "credentials"
	AuditCatAccounts    = "accounts"
	AuditCatEvents      = "events"
	AuditCatConfig      = "configuration"
	AuditCatNotify      = "notifications"
	AuditCatReporting   = "reporting"
	AuditCatSLA         = "service levels"
	// Separate from "configuration", which is about reading and storing what a device
	// holds. This category is about changing it, and somebody auditing a change window
	// wants that on its own rather than mixed in with four hundred nightly backups.
	AuditCatPush = "configuration push"
	// Separate from "configuration" for the same reason push is: that category records
	// the product reading devices, and this one records people deciding what a correct
	// device looks like and which incorrect ones to tolerate.
	AuditCatCompliance = "compliance"
	AuditCatServers    = "servers"
)

// AuditActionInfo describes one action for readers: a label a human can act on, the
// group it belongs to, and the two properties that decide whether a row deserves a
// second look.
type AuditActionInfo struct {
	Code     string `json:"code"`
	Label    string `json:"label"`
	Category string `json:"category"`
	// Security marks actions that concern who may get in, or the secrets that let the
	// product in. These are the rows an intruder would generate.
	Security bool `json:"security"`
	// Silences marks actions that reduce what the product will report. These are the
	// rows that explain a quiet night, and the ones most worth having a trail for:
	// anything that can hide a fault has to leave a mark naming who hid it, or
	// suppression becomes the feature that cannot defend itself after an outage.
	Silences bool `json:"silences"`
}

// auditActions is the catalog. It is keyed by code so the writers above and the
// readers below cannot drift apart.
var auditActions = map[string]AuditActionInfo{
	AuditLogin:        {AuditLogin, "Signed in", AuditCatAccess, true, false},
	AuditLoginFailed:  {AuditLoginFailed, "Sign-in failed", AuditCatAccess, true, false},
	AuditLoginLimited: {AuditLoginLimited, "Too many failed sign-ins", AuditCatAccess, true, false},
	AuditLogout:       {AuditLogout, "Signed out", AuditCatAccess, true, false},
	// Not an ordinary sign-in. Either the identity provider was down, or somebody used the
	// one password that gets past it.
	AuditLoginBreakGlass: {AuditLoginBreakGlass, "Signed in with a break-glass account", AuditCatAccess, true, false},
	// Whoever controls the provider, or which groups are administrators, controls every
	// account here without touching any of them.
	AuditSSOProviderSave:   {AuditSSOProviderSave, "Created or changed an identity provider", AuditCatAccounts, true, false},
	AuditSSOProviderDelete: {AuditSSOProviderDelete, "Deleted an identity provider", AuditCatAccounts, true, false},
	AuditSSOSettings:       {AuditSSOSettings, "Changed how people sign in", AuditCatAccounts, true, false},

	AuditAlertAck: {AuditAlertAck, "Acknowledged an alert", AuditCatAlerting, false, false},
	// Closing is marked as silencing and acknowledging is not, and the difference is
	// the point of having both. An acknowledged alert is still open and still counted;
	// a closed one is gone from the list on one person's say-so. Event rules that
	// clear manually exist precisely because nothing will arrive to contradict that
	// person, so the only record that the condition was ever declared over is this row.
	AuditAlertClose: {AuditAlertClose, "Closed an alert by hand", AuditCatAlerting, false, true},
	AuditRuleSave:   {AuditRuleSave, "Saved an alert rule", AuditCatAlerting, false, false},
	AuditRuleDelete: {AuditRuleDelete, "Deleted an alert rule", AuditCatAlerting, false, true},

	AuditConfigBackup: {AuditConfigBackup, "Asked for a configuration backup", AuditCatConfig, false, false},
	AuditConfigToggle: {AuditConfigToggle, "Turned configuration backup on or off", AuditCatConfig, false, true},
	// The break-glass read. Everywhere else the product serves a redacted rendering
	// with every credential replaced by a fingerprint; this one hands over the real
	// bytes, which is every password, community and key on the device. It is the
	// single most sensitive read in the product, so it is an administrator-only action
	// and the row is written BEFORE the body is returned -- a trail written afterwards
	// is a trail that a crash, or a cancelled request, can omit.
	AuditConfigViewRaw: {AuditConfigViewRaw, "Read a stored configuration unredacted", AuditCatConfig, true, false},
	// Forgetting a host key returns the device to trust-on-first-use, which is exactly
	// what somebody interposing themselves would need done. Marked as security, and
	// as silencing, because it clears a refusal the product was making on purpose.
	AuditConfigHostKeyNew: {AuditConfigHostKeyNew, "Cleared a device's recorded SSH host key", AuditCatConfig, true, true},
	// Written by the product and not by a person: it has masked stored text again under
	// better rules, and the row says which devices' credentials had been readable until
	// then. Security, because that list is what somebody has to act on.
	AuditConfigRemask:    {AuditConfigRemask, "Masked stored configurations again under newer rules", AuditCatConfig, true, false},
	AuditConfigRemaskAsk: {AuditConfigRemaskAsk, "Asked for stored configurations to be masked again", AuditCatConfig, true, false},

	// Security, because saving a channel stores a credential that can post as this
	// product, and because the endpoint is an address this server will then connect
	// to. Silences, because the same call disables a channel -- and a disabled channel
	// is a fault nobody hears about, which is suppression without the word on it.
	AuditNotifyChannelSave:   {AuditNotifyChannelSave, "Created or changed a notification channel", AuditCatNotify, true, true},
	AuditNotifyChannelDelete: {AuditNotifyChannelDelete, "Deleted a notification channel", AuditCatNotify, true, true},
	// A route decides which faults reach which people. Disabling or narrowing one is
	// the quietest way in the product to stop somebody being told, so it is marked as
	// silencing even though most edits widen rather than narrow.
	AuditNotifyRouteSave:   {AuditNotifyRouteSave, "Created or changed a notification route", AuditCatNotify, false, true},
	AuditNotifyRouteDelete: {AuditNotifyRouteDelete, "Deleted a notification route", AuditCatNotify, false, true},
	// Not silencing and not security, but recorded: a test sends a message to a real
	// room, and somebody will eventually ask who did that during an incident.
	AuditNotifyTest: {AuditNotifyTest, "Sent a test notification", AuditCatNotify, false, false},

	// Saving a report changes what a future figure will say -- the scope, the window,
	// and whether maintenance and upstream failures count against a device. Marked as
	// silencing for that last reason: widening the exclusions is the quietest way to
	// make an estate look better than it is, and it leaves no other trace.
	AuditReportSave:   {AuditReportSave, "Created or changed a report", AuditCatReporting, false, true},
	AuditReportDelete: {AuditReportDelete, "Deleted a report", AuditCatReporting, false, false},
	// Running one is recorded because the run is the evidence, and "who produced this
	// number" is the first question asked about a figure somebody disagrees with.
	AuditReportRun: {AuditReportRun, "Ran a report", AuditCatReporting, false, false},
	// Deleting a run deletes evidence. Not marked as security -- it holds no
	// credentials -- but it is the one action here that destroys something somebody
	// may have quoted.
	AuditReportRunDelete: {AuditReportRunDelete, "Deleted a report run", AuditCatReporting, false, false},
	// An export leaves the building. The figures are not secret, but "who sent the
	// availability numbers to the customer, and which run were they from" is a
	// question with a right answer.
	AuditReportExport: {AuditReportExport, "Exported a report", AuditCatReporting, false, false},

	// Saving an objective sets what the product will call a breach. Marked as
	// silencing for the same reason a report is, only more so: lowering a target,
	// widening an exclusion or dropping the coverage floor all turn a missed month into
	// a met one, leave the figures looking impeccable, and leave no other trace. This
	// row is the only place the change is visible afterwards.
	AuditSLASave:   {AuditSLASave, "Created or changed a service level objective", AuditCatSLA, false, true},
	AuditSLADelete: {AuditSLADelete, "Deleted a service level objective", AuditCatSLA, false, true},
	// Re-evaluating recomputes an open period from the samples. It cannot change a
	// closed one, which is the point of closing them, but "who recomputed this and
	// when" is the first question asked when a figure moves between two readings.
	AuditSLAEvaluate: {AuditSLAEvaluate, "Re-evaluated a service level objective", AuditCatSLA, false, false},
	// An export leaves the building, and an SLA export is the one that gets attached
	// to an invoice dispute.
	AuditSLAExport: {AuditSLAExport, "Exported service level figures", AuditCatSLA, false, false},

	// A template is a body of configuration that will be sent to devices, and it may
	// carry credentials, so saving one is both a security action and a change to what a
	// future push will do.
	AuditPushTemplateSave: {AuditPushTemplateSave,
		"Created or changed a configuration template", AuditCatPush, true, false},
	AuditPushTemplateDelete: {AuditPushTemplateDelete,
		"Deleted a configuration template", AuditCatPush, true, false},
	// Asking for a change is not making one. Recorded separately from the approval so
	// that four-eyes is visible in the trail and not only in the policy.
	AuditPushPlan: {AuditPushPlan,
		"Asked for a configuration change to be planned", AuditCatPush, false, false},
	// The row that matters. Marked as a security action because applying a
	// configuration can change who may sign in to a device, what may reach it, and
	// whether this product can see it at all.
	AuditPushApply: {AuditPushApply,
		"Applied a configuration change to devices", AuditCatPush, true, false},
	// Cancelling mid-flight leaves an estate in two states, which is a fact somebody
	// will need the time of.
	AuditPushCancel: {AuditPushCancel, "Cancelled a configuration change", AuditCatPush, false, false},
	// Deleting a job deletes the record of what was done to a network.
	AuditPushDelete: {AuditPushDelete, "Deleted a configuration change record", AuditCatPush, true, false},

	// Saving a policy sets what the product will call a violation. Marked as silencing
	// for the reason an SLA objective is: loosening a rule, narrowing the scope or
	// disabling the policy turns violations into passes, leaves the figures looking
	// better, and leaves no other trace. This row is where that is visible afterwards.
	AuditCompliancePolicySave: {AuditCompliancePolicySave,
		"Created or changed a compliance policy", AuditCatCompliance, false, true},
	// Deleting one removes its verdicts, its history and its exception register. The
	// waivers that go with it survive only here, as the rows that granted them.
	AuditCompliancePolicyDelete: {AuditCompliancePolicyDelete,
		"Deleted a compliance policy", AuditCatCompliance, false, true},
	AuditComplianceEvaluate: {AuditComplianceEvaluate,
		"Asked for a compliance policy to be evaluated", AuditCatCompliance, false, false},
	// The row an auditor asks for by name. A waiver is the one act in this subsystem
	// that makes a known violation stop counting, so it silences by definition -- and
	// the reason and the expiry are recorded here as well as on the waiver, because
	// this copy outlives the policy.
	AuditComplianceWaiverGrant: {AuditComplianceWaiverGrant,
		"Accepted a compliance violation for a time", AuditCatCompliance, false, true},
	AuditComplianceWaiverRevoke: {AuditComplianceWaiverRevoke,
		"Withdrew a compliance waiver", AuditCatCompliance, false, false},
	// An export leaves the building, and a compliance export is the one handed to an
	// assessor: "who produced the evidence, and when" has a right answer.
	AuditComplianceExport: {AuditComplianceExport,
		"Exported compliance results", AuditCatCompliance, false, false},
	// A preview is not normally recorded, because it stores nothing and learns nothing a
	// reader could not. The exception is a draft that checks for a credential nobody has
	// approved: its answer says whether a device uses that credential, which makes it a
	// read of the same thing the raw configuration view is, and that one is recorded.
	AuditComplianceProbe: {AuditComplianceProbe,
		"Tested devices for specific credentials", AuditCatCompliance, true, false},

	AuditServerStart: {AuditServerStart, "Started a monitoring server", AuditCatServers, false, false},
	// Silences: until its work is taken over nobody does it, and what devices send to its
	// address is lost for as long as it is away.
	AuditServerLost: {AuditServerLost, "Lost a monitoring server", AuditCatServers, false, true},
	AuditServerBack: {AuditServerBack, "A lost monitoring server came back", AuditCatServers, false, false},

	AuditMaintCreate: {AuditMaintCreate, "Opened a maintenance window", AuditCatSuppression, false, true},
	AuditMaintUpdate: {AuditMaintUpdate, "Changed a maintenance window", AuditCatSuppression, false, true},
	AuditMaintEnd:    {AuditMaintEnd, "Ended a maintenance window early", AuditCatSuppression, false, false},
	AuditMaintDelete: {AuditMaintDelete, "Deleted a maintenance window", AuditCatSuppression, false, false},

	AuditDeviceUpdate: {AuditDeviceUpdate, "Changed a device", AuditCatDevices, false, false},
	AuditDeviceDelete: {AuditDeviceDelete, "Removed a device from monitoring", AuditCatDevices, false, true},

	AuditTopoRebuild:  {AuditTopoRebuild, "Rebuilt the topology", AuditCatTopology, false, false},
	AuditTopoSetRoots: {AuditTopoSetRoots, "Set the topology roots", AuditCatTopology, false, false},

	AuditDiscoveryStart: {AuditDiscoveryStart, "Started a discovery job", AuditCatDiscovery, false, false},

	AuditCredCreate: {AuditCredCreate, "Added a credential", AuditCatCredentials, true, false},
	AuditCredDelete: {AuditCredDelete, "Deleted a credential", AuditCatCredentials, true, false},
	// Everything sealed before is unreadable after it, and everybody has been signed out. Also
	// what somebody would do who has the server and not its key.
	AuditNewKey: {AuditNewKey, "Started with a new credential key", AuditCatCredentials, true, false},

	// Every account action is a security event. Who holds an account, and at what
	// role, is the complete answer to who can reach the estate's credentials and who
	// can tell the product to stop reporting -- so these rows are the ones an
	// investigation starts from, and none of them is routine.
	AuditUserCreate:   {AuditUserCreate, "Created an account", AuditCatAccounts, true, false},
	AuditUserUpdate:   {AuditUserUpdate, "Changed an account", AuditCatAccounts, true, false},
	AuditUserDisable:  {AuditUserDisable, "Disabled an account", AuditCatAccounts, true, false},
	AuditUserEnable:   {AuditUserEnable, "Re-enabled an account", AuditCatAccounts, true, false},
	AuditUserDelete:   {AuditUserDelete, "Deleted an account", AuditCatAccounts, true, false},
	AuditUserPwReset:  {AuditUserPwReset, "Reset someone's password", AuditCatAccounts, true, false},
	AuditUserPwChange: {AuditUserPwChange, "Changed their own password", AuditCatAccounts, true, false},
	AuditUserSSOLink:  {AuditUserSSOLink, "Signed in through a provider for the first time", AuditCatAccounts, true, false},

	// Silences, because one of the two decisions this records is "discard everything
	// this address sends". An operator reading the trail after a quiet night needs
	// that alongside the maintenance windows, not in a separate category they have to
	// know to look in.
	AuditEventSourceDecide:  {AuditEventSourceDecide, "Decided about an event sender", AuditCatEvents, false, true},
	AuditFlowExporterDecide: {AuditFlowExporterDecide, "Decided about a flow exporter", AuditCatEvents, false, true},
}

// AuditCatalog returns every action the product can record, ordered by category then
// code so the filter control is stable between releases.
//
// The catalog is the vocabulary, not a summary of what happens to be in the table. A
// filter list built from DISTINCT action would offer only actions that have already
// occurred, so the one question worth asking — "has anyone deleted a credential?" —
// would have no control to ask it with until the answer was yes.
func AuditCatalog() []AuditActionInfo {
	out := make([]AuditActionInfo, 0, len(auditActions))
	for _, a := range auditActions {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Code < out[j].Code
	})
	return out
}

// AuditActionsIn returns the codes belonging to one category, or nil if the category
// is not known. Callers use it to turn a category filter into an action list, so the
// database never has to know how actions are grouped.
func AuditActionsIn(category string) []string {
	var out []string
	for _, a := range auditActions {
		if a.Category == category {
			out = append(out, a.Code)
		}
	}
	sort.Strings(out)
	return out
}

// LookupAuditAction describes one code. Unknown codes report themselves as unknown
// rather than being dropped: a row written by a newer version of the product, or by
// hand, must still be visible to a reader running this one. An audit log that hides
// what it cannot classify is worse than one that shows a raw code.
func LookupAuditAction(code string) (AuditActionInfo, bool) {
	a, ok := auditActions[code]
	if !ok {
		return AuditActionInfo{Code: code, Label: code, Category: "other"}, false
	}
	return a, true
}

// KnownAuditAction reports whether a code is in the catalog. The API uses it to reject
// a filter for an action that can never exist, instead of returning an empty page that
// reads as "this never happened".
func KnownAuditAction(code string) bool {
	_, ok := auditActions[code]
	return ok
}

// KnownAuditCategory reports whether a category is in the catalog.
func KnownAuditCategory(category string) bool {
	for _, a := range auditActions {
		if a.Category == category {
			return true
		}
	}
	return false
}
