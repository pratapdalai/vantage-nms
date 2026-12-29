package api

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/devconf"
	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Who may ask about which credentials, and what the audit log is told.
//
// These two sit together because they are the same control seen from each side. A person
// who maintains a policy can always make a violation go away by changing what the policy
// says -- that is what maintaining it means -- so what holds is not a refusal but a
// record good enough to see it in. And a credential check answers a question about a
// secret, so who may ask is decided here and the asking is recorded.

// credentialGate is what a draft asks about credentials that are not public knowledge.
type credentialGate struct {
	// Site is how many distinct credentials the draft checks for that are not on the
	// built-in list of well-known defaults.
	Site int
	// Fresh is how many of those are not on the stored policy either.
	Fresh int
	// Regrouped is set when a rule holding a site credential is not, word for word and
	// scope for scope, one an administrator saved.
	Regrouped bool
}

// gateCredentials compares a draft with the policy it edits, if it edits one.
//
// A credential check answers the question "does this device use X" for an X the author
// chose, and the answer comes back in the response. With nothing in the way, anybody who
// can save a policy could work through a dictionary, two hundred words at a time, against
// secrets this product otherwise lets only an administrator read -- and the masking in
// front of those secrets is a keyed fingerprint precisely so that a dictionary does not
// work on it. So a new candidate is an administrator's to add.
//
// What an administrator approves is the QUESTION and not the word. "Does any router use
// one of these three" is a check; the same three words in three rules is "which of these
// is this router's community", and the same rule pointed at other devices, or at another
// class of secret, is a question nobody approved. So for everybody else a rule holding a
// site credential has to stay exactly as it was saved, in the scope it was saved for.
// Everything else about the policy is theirs to change, that rule's name and remediation
// included, and so is removing the rule.
//
// What this does not hide: the built-in words can be tested by anyone, so a rule holding
// those and exactly ONE site credential identifies the devices that use it. That is what
// such a rule is for, and an administrator chose to write it.
func gateCredentials(p model.CompliancePolicy, stored *model.CompliancePolicy) credentialGate {
	public := devconf.DefaultCandidates()
	approved, questions := map[string]bool{}, map[string]bool{}
	if stored != nil {
		for _, r := range stored.Rules {
			for _, w := range r.Wordlist {
				approved[w] = true
			}
			questions[credentialQuestion(*stored, r)] = true
		}
	}

	var g credentialGate
	site, fresh := map[string]bool{}, map[string]bool{}
	for _, r := range p.Rules {
		holds := false
		for _, w := range r.Wordlist {
			if public[w] {
				continue
			}
			holds, site[w] = true, true
			if !approved[w] {
				fresh[w] = true
			}
		}
		if holds && !questions[credentialQuestion(p, r)] {
			g.Regrouped = true
		}
	}
	g.Site, g.Fresh = len(site), len(fresh)
	return g
}

// credentialQuestion is everything about a credential rule that decides what its answer
// reveals: the words asked about together, the secrets they are compared with, and the
// devices they are asked of.
func credentialQuestion(p model.CompliancePolicy, r model.ComplianceRule) string {
	words, classes, platforms := sorted(r.Wordlist), sorted(r.Classes), sorted(r.Platforms)
	b, _ := json.Marshal([]any{words, classes, platforms, p.Kind, canonicalSelector(p.Selector)})
	return string(b)
}

// sorted is a sorted copy, and never nil. A list that was never given and one given as
// empty are the same question, and they reach here as different things: a stored rule
// comes back from JSON without the lists it had nothing in.
func sorted[T cmp.Ordered](in []T) []T {
	out := append([]T{}, in...)
	slices.Sort(out)
	return out
}

// canonicalSelector puts a selector in one order, so that the same devices named in a
// different order are the same scope.
func canonicalSelector(s model.Selector) string {
	s.DeviceIDs, s.SiteIDs = sorted(s.DeviceIDs), sorted(s.SiteIDs)
	s.Platforms, s.Roles = sorted(s.Platforms), sorted(s.Roles)
	b, _ := json.Marshal(s) // a map marshals with its keys sorted
	return string(b)
}

// refusal explains why an operator may not do this, or is "" if they may. It says how
// many and never which: the caller knows, and an error is logged by things that should not.
func (g credentialGate) refusal() string {
	switch {
	case g.Fresh > 0:
		noun := "a credential that is"
		if g.Fresh != 1 {
			noun = strconv.Itoa(g.Fresh) + " credentials that are"
		}
		return "this checks for " + noun + " not on the built-in list of well-known defaults. " +
			"Adding one is an administrator's action: the result says whether a device uses it, " +
			"which makes each one a guess at a secret only administrators may read"
	case g.Regrouped:
		return "this policy checks for credentials an administrator added, and this changes which of them are " +
			"checked together, which kinds of secret they are compared with, or which devices are asked. " +
			"Any of those can show which device uses which credential, so it is an administrator's action. " +
			"The rest of the policy can be changed freely"
	}
	return ""
}

// ---------------------------------------------------------------------------
// The audit record
// ---------------------------------------------------------------------------

// auditRule is a rule as the audit log keeps it: what it checks, in full, because "one
// rule was changed" does not say whether the control still exists. Candidate credentials
// are counted and never listed, and one written into a pattern is taken out of it. The
// log is exported too.
func auditRule(r model.ComplianceRule, reg *drivers.Registry) map[string]any {
	r = devconf.HideRuleCredentials(r, reg)
	out := map[string]any{"kind": string(r.Kind)}
	if r.Pattern != "" {
		out["pattern"] = r.Pattern
	}
	if r.Within != "" {
		out["within"] = r.Within
	}
	if len(r.Platforms) > 0 {
		out["platforms"] = r.Platforms
	}
	if len(r.Classes) > 0 {
		out["classes"] = r.Classes
	}
	if r.Kind == model.RuleWeakSecret {
		out["credentials"] = len(r.Wordlist)
	}
	return out
}

func namedAuditRule(r model.ComplianceRule, reg *drivers.Registry) map[string]any {
	out := auditRule(r, reg)
	out["name"] = r.Name
	return out
}

// auditPolicyChange records what an edit did to the control: the devices it covers and
// the rules it applies, before and after.
//
// This matters more here than for most objects. Moving a policy off the one router that
// breaks it, or changing a pattern so that it can never match, turns a violation into a
// clean report without touching the network -- and neither shows in a count of rules or
// in the words "1 named device".
func auditPolicyChange(detail map[string]any, was *model.CompliancePolicy, now model.CompliancePolicy, reg *drivers.Registry) {
	detail["selector"] = now.Selector

	before := map[string]model.ComplianceRule{}
	if was != nil {
		if canonicalSelector(was.Selector) != canonicalSelector(now.Selector) {
			detail["was_selector"] = was.Selector
			detail["was_scope"] = describeSelector(was.Selector)
		}
		if was.Kind != now.Kind {
			detail["was_kind"] = string(was.Kind)
		}
		if was.Severity != now.Severity {
			detail["was_severity"] = string(was.Severity)
		}
		if was.Name != now.Name {
			detail["was_name"] = was.Name
		}
		// A policy that has stopped telling anybody looks the same on its page as one with
		// nothing to tell.
		if was.ChannelName != now.ChannelName {
			detail["was_announced_to"] = was.ChannelName
			detail["announced_to"] = now.ChannelName
		}
		for _, r := range was.Rules {
			before[strings.ToLower(r.Name)] = r
		}
	}

	var added, changed, removed []any
	for _, r := range now.Rules {
		k := strings.ToLower(r.Name)
		old, had := before[k]
		if !had {
			added = append(added, namedAuditRule(r, reg))
			continue
		}
		delete(before, k)
		a, b := auditRule(old, reg), auditRule(r, reg)
		sameWords := credentialQuestion(model.CompliancePolicy{}, old) == credentialQuestion(model.CompliancePolicy{}, r) &&
			old.Pattern == r.Pattern && old.Within == r.Within
		if marshalled(a) == marshalled(b) && sameWords {
			continue
		}
		entry := map[string]any{"name": r.Name, "was": a, "now": b}
		if marshalled(a) == marshalled(b) {
			// Swapped one for one, so the counts agree and nothing above shows it.
			entry["credentials_changed"] = true
		}
		changed = append(changed, entry)
	}
	if was != nil {
		for _, r := range was.Rules { // in the policy's own order, not the map's
			if _, gone := before[strings.ToLower(r.Name)]; gone {
				removed = append(removed, namedAuditRule(r, reg))
			}
		}
	}
	for k, v := range map[string][]any{"rules_added": added, "rules_changed": changed, "rules_removed": removed} {
		if len(v) > 0 {
			detail[k] = v
		}
	}
}

func marshalled(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// auditEntry fills in the parts every compliance audit row has in common.
func auditEntry(r *http.Request, action, kind string, id int64, detail map[string]any) *store.AuditEntry {
	return &store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: action,
		ObjectKind: kind, ObjectID: strconv.FormatInt(id, 10),
		Detail: detail, SourceIP: clientIP(r),
	}
}

// writeDecisionError answers a write that was conditional on being recorded, or on the
// thing it changes being as the caller saw it.
func (s *Server) writeDecisionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotAudited):
		s.d.Log.Error("a compliance decision could not be recorded, so it was not made", "error", err)
		writeError(w, http.StatusInternalServerError,
			"this could not be written to the audit log, so it was not done")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict,
			"somebody else changed this while you were working on it, so nothing was saved. "+
				"Reload it to see what they did, and make your change again")
	default:
		writeStoreError(w, err)
	}
}
