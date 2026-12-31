// Package drivers implements declarative device support.
//
// Architectural rule (research/03-GAPS-AND-STRATEGY.md §3 rule 6): device support is
// DATA, not code. A driver is a YAML document describing how to recognise a platform,
// how to pull its identity out of sysDescr, which vendor OIDs carry CPU and memory,
// and which neighbour-discovery protocols it speaks. Adding a platform is therefore a
// file, reviewable by a network engineer, shippable without a release — which is how
// LibreNMS reached ~1000 platform definitions and the only realistic way to compete
// with NetBrain's driver library.
//
// Built-in drivers are embedded so an air-gapped install needs no extra files; a
// directory of operator-supplied drivers can be layered on top at startup.
package drivers

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed defs/*.yaml
var builtinFS embed.FS

// MetricKind selects how a metric is derived from SNMP data.
type MetricKind string

const (
	// KindScalar reads a single OID instance (".0" appended).
	KindScalar MetricKind = "scalar"
	// KindTableMax walks a column and takes the highest value — the right choice for
	// per-core CPU tables, where the busiest core is what matters.
	KindTableMax MetricKind = "table_max"
	// KindTableAvg walks a column and averages it.
	KindTableAvg MetricKind = "table_avg"
	// KindTableFirst walks a column and takes the lowest-indexed value.
	KindTableFirst MetricKind = "table_first"
	// KindRatioPct computes used / (used + free) * 100, which is how most vendors
	// expose memory.
	KindRatioPct MetricKind = "ratio_pct"
)

// MetricSpec describes one derived metric.
type MetricSpec struct {
	// Name is the stored metric name, e.g. "cpu.util_pct".
	Name string     `yaml:"name"`
	Kind MetricKind `yaml:"kind"`

	// OID is the source for scalar and table kinds.
	OID string `yaml:"oid,omitempty"`
	// FallbackOIDs are tried in order when OID yields nothing. Vendors move their
	// CPU OID between software trains more often than anyone would like.
	FallbackOIDs []string `yaml:"fallback_oids,omitempty"`

	// UsedOID and FreeOID drive KindRatioPct.
	UsedOID string `yaml:"used_oid,omitempty"`
	FreeOID string `yaml:"free_oid,omitempty"`

	// Scale multiplies the raw value (e.g. 0.01 for per-mille sources).
	Scale float64 `yaml:"scale,omitempty"`
	// Max clamps implausible readings; agents do return nonsense.
	Max float64 `yaml:"max,omitempty"`
}

// MatchSpec decides whether a driver applies to a device.
type MatchSpec struct {
	// SysObjectIDPrefixes match the enterprise OID tree, which identifies the vendor
	// reliably but rarely the operating system.
	SysObjectIDPrefixes []string `yaml:"sysobjectid_prefixes,omitempty"`
	// SysDescrPatterns are regexes against sysDescr. These are what separate IOS-XE
	// from NX-OS, since both live under enterprise 9.
	SysDescrPatterns []string `yaml:"sysdescr_patterns,omitempty"`
	// Priority breaks ties; higher wins. Specific platforms outrank family fallbacks.
	Priority int `yaml:"priority"`

	compiled []*regexp.Regexp
}

// ExtractSpec pulls a field out of sysDescr with a regex capture group.
type ExtractSpec struct {
	Pattern string `yaml:"pattern"`
	// Group is the capture group to take; defaults to 1.
	Group int `yaml:"group,omitempty"`

	re *regexp.Regexp
}

// IdentitySpec describes how to read identity fields from sysDescr.
type IdentitySpec struct {
	OSVersion []ExtractSpec `yaml:"os_version,omitempty"`
	Model     []ExtractSpec `yaml:"model,omitempty"`
	// PreferEntityChassis asks the collector to trust ENTITY-MIB over sysDescr for
	// model and serial, which is correct on most modern platforms.
	PreferEntityChassis bool `yaml:"prefer_entity_chassis,omitempty"`
}

// DiscoverySpec describes the device's topology capabilities.
type DiscoverySpec struct {
	// NeighborProtocols is an ordered preference list: "lldp", "cdp".
	NeighborProtocols []string `yaml:"neighbor_protocols,omitempty"`
	// RouteTable enables ipCidrRouteTable collection for path tracing. Disabled for
	// pure L2 access switches where the table is empty or enormous and useless.
	RouteTable bool `yaml:"route_table,omitempty"`
	// IfNameNormalisation maps abbreviated port names seen in CDP/LLDP to the full
	// interface names the device reports in IF-MIB.
	IfNamePrefixes map[string]string `yaml:"if_name_prefixes,omitempty"`
}

// Driver is a complete platform definition.
type Driver struct {
	Key         string        `yaml:"key"`
	Vendor      string        `yaml:"vendor"`
	DisplayName string        `yaml:"display_name"`
	Match       MatchSpec     `yaml:"match"`
	Identity    IdentitySpec  `yaml:"identity"`
	Metrics     []MetricSpec  `yaml:"metrics,omitempty"`
	Discovery   DiscoverySpec `yaml:"discovery"`
	Config      ConfigSpec    `yaml:"config"`
	// Source records where the definition came from, for support purposes.
	Source string `yaml:"-"`
}

// ConfigSpec describes how to retrieve and interpret a platform's configuration.
//
// This is data for the same reason the rest of a driver is (see the package comment):
// the person who knows that NX-OS writes "!Time: " into every "show running-config" is
// a network engineer, and requiring a Go release to teach the product that is how a
// driver library stops growing.
type ConfigSpec struct {
	// Setup runs before anything is read. In practice this is the pager: a device that
	// stops every 24 lines with "--More--" will hang a reader that is not expecting it,
	// and turning the pager off is more reliable than parsing around it.
	Setup []string `yaml:"setup,omitempty"`

	// Running and Startup are the retrieval commands. An empty Startup means the
	// platform has no separate startup configuration -- Junos commits, FortiOS saves
	// as it goes -- and is not the same as a startup config that could not be read.
	Running string `yaml:"running,omitempty"`
	Startup string `yaml:"startup,omitempty"`

	// Prompt overrides the generic prompt detection for a platform whose prompt does
	// not end in one of the usual characters.
	Prompt string `yaml:"prompt,omitempty"`

	// Volatile lines are removed before the configuration is hashed, compared or
	// shown as a diff. Everything here is something a device rewrites on its own: a
	// timestamp, a byte count, an NTP drift figure. Each pattern is anchored by the
	// author, not by this code, so a pattern can match mid-line where it needs to.
	Volatile []string `yaml:"volatile,omitempty"`

	// Redact adds platform-specific secret patterns to the built-in baseline. It can
	// only ever add: the baseline is in Go precisely so that no edit to a YAML file can
	// stop a password being masked.
	Redact []RedactSpec `yaml:"redact,omitempty"`

	// ChangeEvent says which syslog message announces a configuration change on this
	// platform, and how to read the author out of it. This is what lets a stored
	// version name a person instead of appearing from nowhere.
	ChangeEvent ChangeEventSpec `yaml:"change_event,omitempty"`

	// Push says how -- and whether -- this platform may be written to. Everything
	// about writing is declared here rather than inferred, because the inference a
	// product would have to make is "this platform probably accepts the commands I
	// generated", and the cost of being wrong about that is a device off the network.
	Push PushSpec `yaml:"push,omitempty"`

	compiledVolatile []*regexp.Regexp
}

// RestoreStrategy says how a stored version can be put back on a device.
//
// This is the decision the whole subsystem turns on, and it is the one thing almost
// every tool in this space gets wrong. A configuration CLI is ADDITIVE: pasting a
// stored running-config into "configure terminal" does not remove the lines that were
// added since it was taken. It merges them. The device ends up in a state that matches
// neither the backup nor what it had before, and the product reports success.
//
// So a restore is either native -- the platform has a real whole-configuration replace,
// and then it is exact -- or it is derived from a diff, and then the product says it
// was derived. There is no third option in which pasting a file is a restore.
const (
	// RestoreReplace means the platform can be told to make its configuration equal to
	// a given text, in one operation, atomically. Junos "load override" is the real
	// example. Preferred wherever it exists, because the result is exactly the stored
	// version rather than the product's reading of it.
	RestoreReplace = "replace"
	// RestoreDiff means the product computes the difference between what the device
	// has now and the target, and emits the commands to close it -- negations for what
	// must go, the lines themselves for what must come back. Correct, but derived: the
	// plan is the product's reasoning and has to be read as such.
	RestoreDiff = "diff"
	// RestoreNone means this product will not generate a restore for this platform.
	// FortiOS is the case: its configuration is block-structured, a line-oriented
	// negation is not meaningful in it, and a plausible-looking plan would be the
	// dangerous outcome. A snippet an operator wrote by hand still pushes.
	RestoreNone = "none"
)

// ConfirmMode says whether the device can undo a change on its own.
const (
	// ConfirmNative means the platform has a real confirmed-commit: the change is
	// applied with a timer, and the device reverts it by itself unless the product
	// comes back and confirms. This is the single most valuable safety property in
	// configuration management, because the change that locks you out is the one you
	// cannot undo by hand.
	ConfirmNative = "native"
	// ConfirmNone means it does not. Not hidden and not worked around: a plan against
	// such a platform carries the warning, in the words an operator needs, that if this
	// change removes the collector's path to the device then nothing here can put it
	// back.
	ConfirmNone = "none"
)

// PushSpec is how a platform is written to.
//
// The placeholders {minutes}, {hhmmss} and {session} are substituted by the executor.
// They exist because the three platforms with a real confirmed-commit spell it three
// different ways -- IOS-XE arms a revert timer as it enters configuration mode, Junos
// commits with a timer on the way out, and EOS does the work in a named session -- and
// a single pair of enter/confirm hooks with substitution covers all three without the
// executor knowing which vendor it is talking to.
type PushSpec struct {
	// Enabled is declared, not derived. A platform whose push commands nobody has
	// filled in and a platform somebody decided not to write to look identical from
	// the outside, and only one of them should accept a push.
	Enabled bool `yaml:"enabled"`

	// Enter and Exit bracket configuration mode. Empty Enter is legitimate: FortiOS has
	// no global configuration mode and every block brackets itself.
	Enter []string `yaml:"enter,omitempty"`
	Exit  []string `yaml:"exit,omitempty"`

	// Commit makes the change take effect, on a platform where typing it does not.
	// Junos is the only common one. Empty everywhere else, and that emptiness is
	// meaningful: on IOS the line is live the moment it is accepted, which is why a
	// failed push there has already half-happened and a failed commit on Junos has not.
	Commit string `yaml:"commit,omitempty"`

	// Save persists the running configuration across a reload. Empty on a platform
	// where the commit already did that. This is the counterpart of the "unsaved"
	// finding the backup subsystem reports: a push that is not saved is a change that
	// disappears at the next power cut.
	Save string `yaml:"save,omitempty"`
	// SaveConfirm answers the confirmation prompt some platforms print after a save.
	SaveConfirm string `yaml:"save_confirm,omitempty"`

	// Restore is one of the RestoreStrategy constants.
	Restore string `yaml:"restore,omitempty"`
	// ReplaceBegin opens a whole-configuration load, ReplaceEnd closes it. Only read
	// when Restore is "replace".
	ReplaceBegin string `yaml:"replace_begin,omitempty"`
	ReplaceEnd   string `yaml:"replace_end,omitempty"`

	// Negate is the prefix that removes a configuration line: "no " nearly everywhere,
	// "delete " on Junos. Only read when Restore is "diff".
	Negate string `yaml:"negate,omitempty"`

	// Syntax is one of the Syntax constants: how the platform says what a command is
	// inside of. Planning and verifying a snippet both turn on it.
	Syntax string `yaml:"syntax,omitempty"`

	// Confirm is one of the ConfirmMode constants.
	Confirm string `yaml:"confirm,omitempty"`
	// ConfirmEnter replaces Enter when the push is being made with a timer.
	ConfirmEnter []string `yaml:"confirm_enter,omitempty"`
	// ConfirmBegin is sent after the body and before leaving configuration mode, on a
	// platform that arms its timer on the way out rather than on the way in.
	ConfirmBegin string `yaml:"confirm_begin,omitempty"`
	// ConfirmCommit makes an armed change permanent. Sent only after the device has
	// been seen to still be reachable and the result verified.
	ConfirmCommit string `yaml:"confirm_commit,omitempty"`
	// ConfirmAbort gives the change up immediately rather than waiting for the timer.
	ConfirmAbort string `yaml:"confirm_abort,omitempty"`

	// Errors are the platform's in-band error markers.
	//
	// Network CLIs report a rejected command on the same stream as everything else and
	// then carry on accepting the next one. A pusher that does not read them will send
	// forty lines, have the device refuse the third, and report success -- which is how
	// a half-applied configuration gets called a successful change. Every command's
	// reply is matched against these, and a match stops the batch.
	Errors []string `yaml:"errors,omitempty"`

	// Progress is what the platform says while it does as it was told, in a form that
	// would otherwise be taken for one of the above.
	Progress []string `yaml:"progress,omitempty"`

	// Proceed is a question that some command is answered with, and that is answered with
	// the return key. Nothing but the command that was approved leads to it, and until it
	// is answered there is no prompt.
	Proceed string `yaml:"proceed,omitempty"`

	compiledErrors   []*regexp.Regexp
	compiledProgress []*regexp.Regexp
	compiledProceed  *regexp.Regexp
}

const (
	// SyntaxIndented is blocks entered by a command and shown by indentation.
	SyntaxIndented = "indented"
	// SyntaxBlocks is FortiOS: config, edit, next, end.
	SyntaxBlocks = "blocks"
	// SyntaxStatements is Junos: a change is "set" and "delete" with a whole path, and the
	// configuration is shown in braces.
	SyntaxStatements = "statements"
)

// RedactSpec masks a secret in one line, or a block of them.
type RedactSpec struct {
	// Pattern matches the line. Group is the capture holding the secret; 1 by default.
	Pattern string `yaml:"pattern"`
	Group   int    `yaml:"group,omitempty"`
	// Class is one of model.SecretClass; it is shown in place of the value.
	Class string `yaml:"class,omitempty"`

	// BlockEnd turns the rule into a block: Pattern opens it, BlockEnd closes it, and
	// everything between is replaced by a single token. Private keys and certificates
	// are several hundred lines of base64 and a line rule cannot see them.
	BlockEnd string `yaml:"block_end,omitempty"`

	re    *regexp.Regexp
	endRe *regexp.Regexp
}

// Compiled exposes the compiled pattern to the redactor.
func (r *RedactSpec) Compiled() *regexp.Regexp { return r.re }

// CompiledEnd exposes the compiled block terminator, nil for a line rule.
func (r *RedactSpec) CompiledEnd() *regexp.Regexp { return r.endRe }

// ChangeEventSpec reads the author out of a configuration-change notification.
type ChangeEventSpec struct {
	// Tags are the syslog tags that announce a change -- on IOS the mnemonic
	// %SYS-5-CONFIG_I, which is the tag and not part of the message body.
	Tags []string `yaml:"tags,omitempty"`
	// Pattern is matched against the message with named groups "who" and "from".
	Pattern string `yaml:"pattern,omitempty"`

	re *regexp.Regexp
}

// Compiled exposes the compiled attribution pattern.
func (c *ChangeEventSpec) Compiled() *regexp.Regexp { return c.re }

// SupportsConfig reports whether a configuration can be retrieved at all.
func (d *Driver) SupportsConfig() bool { return strings.TrimSpace(d.Config.Running) != "" }

// HasStartupConfig reports whether the platform holds a separate startup
// configuration. False means "there is nothing to compare", which the product must say
// rather than reporting the device as saved.
func (d *Driver) HasStartupConfig() bool { return strings.TrimSpace(d.Config.Startup) != "" }

// SupportsPush reports whether this platform may be written to at all.
//
// It also requires the read path, and that is not belt-and-braces: a push verifies
// itself by capturing the configuration afterwards and comparing it with what was
// intended. A platform that cannot be read can still be written to, but nothing could
// then say whether the write worked -- and an unverifiable change to a production
// device is exactly what this subsystem exists not to make.
func (d *Driver) SupportsPush() bool { return d.Config.Push.Enabled && d.SupportsConfig() }

// RestoreStrategy is how a stored version can be put back, or "none".
func (d *Driver) RestoreStrategy() string {
	if !d.SupportsPush() {
		return RestoreNone
	}
	switch d.Config.Push.Restore {
	case RestoreReplace, RestoreDiff:
		return d.Config.Push.Restore
	default:
		return RestoreNone
	}
}

// ConfirmSupported reports whether the device can undo a change by itself.
func (d *Driver) ConfirmSupported() bool {
	return d.SupportsPush() && d.Config.Push.Confirm == ConfirmNative &&
		d.Config.Push.ConfirmCommit != ""
}

// NeedsSave reports whether a pushed change is lost at the next reload unless saved.
func (d *Driver) NeedsSave() bool { return strings.TrimSpace(d.Config.Push.Save) != "" }

// IsCommandError reports whether a device's reply to a configuration command is a
// refusal.
//
// Matched per line rather than against the whole reply, because the markers are
// anchored to the start of a line and a device that echoes a long banner before its
// error would otherwise defeat an anchored pattern run over the join.
func (d *Driver) IsCommandError(reply string) bool {
	if len(d.Config.Push.compiledErrors) == 0 {
		return false
	}
	for _, ln := range strings.Split(reply, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || slices.ContainsFunc(d.Config.Push.compiledProgress,
			func(re *regexp.Regexp) bool { return re.MatchString(ln) }) {
			continue
		}
		for _, re := range d.Config.Push.compiledErrors {
			if re.MatchString(ln) {
				return true
			}
		}
	}
	return false
}

// AsksToProceed reports whether a device's reply ends in the question whether to go on.
func (d *Driver) AsksToProceed(reply string) bool {
	return d.Config.Push.compiledProceed != nil && d.Config.Push.compiledProceed.MatchString(reply)
}

// PushErrorPatternCount is how many refusal markers this platform declares, for the
// capability page. Zero on a push-enabled platform is a driver bug and the API says so
// rather than letting a push run blind.
func (d *Driver) PushErrorPatternCount() int { return len(d.Config.Push.compiledErrors) }

// IsVolatile reports whether a configuration line is one the device rewrites by itself
// and should therefore not count as a change.
func (d *Driver) IsVolatile(line string) bool {
	for _, re := range d.Config.compiledVolatile {
		if re.MatchString(line) {
			return true
		}
	}
	return false
}

// VolatileCount is how many patterns the driver declares, for the UI to show.
func (d *Driver) VolatileCount() int { return len(d.Config.compiledVolatile) }

// SupportsCDP reports whether CDP collection should be attempted.
func (d *Driver) SupportsCDP() bool { return hasProto(d.Discovery.NeighborProtocols, "cdp") }

// SupportsLLDP reports whether LLDP collection should be attempted.
func (d *Driver) SupportsLLDP() bool { return hasProto(d.Discovery.NeighborProtocols, "lldp") }

func hasProto(list []string, want string) bool {
	for _, p := range list {
		if strings.EqualFold(p, want) {
			return true
		}
	}
	return false
}

// NormaliseIfName expands an abbreviated interface name ("Gi0/1" -> "GigabitEthernet0/1")
// so a neighbour's reported port can be matched against the interface inventory.
func (d *Driver) NormaliseIfName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	// Longest prefix first so "TenGig" is not shadowed by "Te".
	keys := make([]string, 0, len(d.Discovery.IfNamePrefixes))
	for k := range d.Discovery.IfNamePrefixes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })

	lower := strings.ToLower(name)
	for _, k := range keys {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lower, lk) {
			rest := name[len(k):]
			// Only expand when what follows looks like a port number, so a full
			// name such as "GigabitEthernet0/1" is left alone.
			if rest == "" || (rest[0] >= '0' && rest[0] <= '9') {
				return d.Discovery.IfNamePrefixes[k] + rest
			}
		}
	}
	return name
}

// ExtractOSVersion applies the driver's version patterns to sysDescr.
func (d *Driver) ExtractOSVersion(sysDescr string) string {
	return applyExtracts(d.Identity.OSVersion, sysDescr)
}

// ExtractModel applies the driver's model patterns to sysDescr.
func (d *Driver) ExtractModel(sysDescr string) string {
	return applyExtracts(d.Identity.Model, sysDescr)
}

func applyExtracts(specs []ExtractSpec, s string) string {
	for i := range specs {
		if specs[i].re == nil {
			continue
		}
		m := specs[i].re.FindStringSubmatch(s)
		g := specs[i].Group
		if g == 0 {
			g = 1
		}
		if len(m) > g {
			if v := strings.TrimSpace(m[g]); v != "" {
				return v
			}
		}
	}
	return ""
}

// score returns how well this driver matches an identified device, and whether it
// matches at all. A sysDescr pattern is stronger evidence than an enterprise-OID
// prefix, because the prefix only identifies the vendor.
func (d *Driver) score(sysObjectID, sysDescr string) (int, bool) {
	oidHit := false
	for _, p := range d.Match.SysObjectIDPrefixes {
		p = strings.TrimPrefix(p, ".")
		if sysObjectID == p || strings.HasPrefix(sysObjectID, p+".") {
			oidHit = true
			break
		}
	}

	descrHit := false
	for _, re := range d.Match.compiled {
		if re.MatchString(sysDescr) {
			descrHit = true
			break
		}
	}

	switch {
	case oidHit && descrHit:
		return 1000 + d.Match.Priority, true
	case descrHit:
		return 500 + d.Match.Priority, true
	case oidHit && len(d.Match.SysDescrPatterns) == 0:
		// Vendor-only match is acceptable only for drivers that do not rely on
		// sysDescr to distinguish themselves from a sibling platform.
		return 100 + d.Match.Priority, true
	}
	return 0, false
}

// Registry holds loaded drivers.
type Registry struct {
	drivers map[string]*Driver
	ordered []*Driver
}

// Load builds a registry from the embedded definitions plus an optional directory of
// operator-supplied ones. Operator drivers override built-ins with the same key, so a
// customer can fix a platform definition without waiting for a release.
func Load(extraDir string) (*Registry, error) {
	r := &Registry{drivers: map[string]*Driver{}}

	err := fs.WalkDir(builtinFS, "defs", func(path string, de fs.DirEntry, err error) error {
		if err != nil || de.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		body, err := builtinFS.ReadFile(path)
		if err != nil {
			return err
		}
		return r.add(body, "builtin:"+filepath.Base(path))
	})
	if err != nil {
		return nil, err
	}

	if extraDir != "" {
		entries, err := os.ReadDir(extraDir)
		if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("read driver dir %s: %w", extraDir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
				continue
			}
			p := filepath.Join(extraDir, e.Name())
			body, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			if err := r.add(body, p); err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
		}
	}

	r.reindex()
	if len(r.ordered) == 0 {
		return nil, fmt.Errorf("no device drivers loaded")
	}
	return r, nil
}

func (r *Registry) add(body []byte, source string) error {
	var d Driver
	if err := yaml.Unmarshal(body, &d); err != nil {
		return fmt.Errorf("parse driver: %w", err)
	}
	if d.Key == "" {
		return fmt.Errorf("driver in %s has no key", source)
	}
	d.Source = source

	for _, p := range d.Match.SysDescrPatterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("driver %s: bad sysdescr pattern %q: %w", d.Key, p, err)
		}
		d.Match.compiled = append(d.Match.compiled, re)
	}
	for i := range d.Identity.OSVersion {
		re, err := regexp.Compile(d.Identity.OSVersion[i].Pattern)
		if err != nil {
			return fmt.Errorf("driver %s: bad os_version pattern: %w", d.Key, err)
		}
		d.Identity.OSVersion[i].re = re
	}
	for i := range d.Identity.Model {
		re, err := regexp.Compile(d.Identity.Model[i].Pattern)
		if err != nil {
			return fmt.Errorf("driver %s: bad model pattern: %w", d.Key, err)
		}
		d.Identity.Model[i].re = re
	}

	if err := compileConfigSpec(&d); err != nil {
		return err
	}

	r.drivers[d.Key] = &d
	return nil
}

// compileConfigSpec validates the configuration-management patterns at load time.
//
// Every one of these is refused rather than skipped on a compile error. A redaction
// pattern that silently failed to compile would mask nothing and the only evidence
// would be a secret in a stored config, discovered by whoever reads it next; a
// volatile pattern that silently failed would report a change on every cycle. Both are
// worth refusing to start for.
func compileConfigSpec(d *Driver) error {
	c := &d.Config
	for _, p := range c.Volatile {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("driver %s: bad volatile pattern %q: %w", d.Key, p, err)
		}
		c.compiledVolatile = append(c.compiledVolatile, re)
	}
	for i := range c.Redact {
		r := &c.Redact[i]
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return fmt.Errorf("driver %s: bad redact pattern %q: %w", d.Key, r.Pattern, err)
		}
		if r.Group < 0 {
			return fmt.Errorf("driver %s: redact pattern %q has a negative group", d.Key, r.Pattern)
		}
		if r.Group == 0 {
			r.Group = 1
		}
		if r.BlockEnd == "" && re.NumSubexp() < r.Group {
			// A line rule whose group does not exist would mask the whole line, which
			// looks like redaction working and is in fact redaction destroying the
			// config. Refuse it at load.
			return fmt.Errorf("driver %s: redact pattern %q has no capture group %d",
				d.Key, r.Pattern, r.Group)
		}
		r.re = re
		if r.BlockEnd != "" {
			endRe, err := regexp.Compile(r.BlockEnd)
			if err != nil {
				return fmt.Errorf("driver %s: bad block_end pattern %q: %w", d.Key, r.BlockEnd, err)
			}
			r.endRe = endRe
		}
	}
	if p := c.ChangeEvent.Pattern; p != "" {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("driver %s: bad change_event pattern %q: %w", d.Key, p, err)
		}
		c.ChangeEvent.re = re
	}
	if c.Running == "" && (len(c.Volatile) > 0 || len(c.Redact) > 0) {
		// A driver that describes how to clean a configuration but not how to fetch one
		// is almost certainly a half-finished edit, and it would present as "this
		// platform has no configuration support" with no clue why.
		return fmt.Errorf("driver %s: config patterns are defined but no running command is", d.Key)
	}
	return compilePushSpec(d)
}

// compilePushSpec validates the write path at load time.
//
// Every check here refuses to start rather than degrading, and they are the strictest
// in the file on purpose. A driver that cannot read a configuration yields no backups
// and somebody notices. A driver whose push spec is subtly wrong yields a change that
// was sent to a production device and reported as successful, and nobody notices until
// the device does something unexpected. The asymmetry is the whole argument.
func compilePushSpec(d *Driver) error {
	p := &d.Config.Push
	if !p.Enabled {
		// Still refuse a spec that is filled in but switched off, because the likeliest
		// reading of one is that somebody wrote the commands and forgot the flag, and
		// the symptom -- "this platform cannot be pushed to" with a complete spec
		// sitting in the file -- is the kind of thing that costs an afternoon.
		if len(p.Enter) > 0 || p.Commit != "" || p.Save != "" || p.Restore != "" {
			return fmt.Errorf("driver %s: push commands are defined but push.enabled is false", d.Key)
		}
		return nil
	}
	if d.Config.Running == "" {
		// Verification reads the configuration back. Without a read command the product
		// could send a change and never be able to say whether it took.
		return fmt.Errorf("driver %s: push is enabled but no running command is defined, so a push could never be verified", d.Key)
	}

	switch p.Restore {
	case "", RestoreNone:
		p.Restore = RestoreNone
	case RestoreDiff:
		if strings.TrimSpace(p.Negate) == "" {
			// A diff-derived restore with no negation prefix would emit the additions
			// and silently drop every removal, which is precisely the merge-instead-of-
			// restore failure this strategy exists to avoid.
			return fmt.Errorf("driver %s: restore is %q but no negate prefix is defined", d.Key, RestoreDiff)
		}
	case RestoreReplace:
		if strings.TrimSpace(p.ReplaceBegin) == "" {
			return fmt.Errorf("driver %s: restore is %q but no replace_begin command is defined", d.Key, RestoreReplace)
		}
	default:
		return fmt.Errorf("driver %s: unknown restore strategy %q", d.Key, p.Restore)
	}

	switch p.Syntax {
	case "":
		p.Syntax = SyntaxIndented
	case SyntaxIndented, SyntaxBlocks, SyntaxStatements:
	default:
		return fmt.Errorf("driver %s: unknown push syntax %q", d.Key, p.Syntax)
	}

	switch p.Confirm {
	case "", ConfirmNone:
		p.Confirm = ConfirmNone
		if p.ConfirmBegin != "" || p.ConfirmCommit != "" || len(p.ConfirmEnter) > 0 {
			return fmt.Errorf("driver %s: confirmed-commit commands are defined but confirm is %q", d.Key, ConfirmNone)
		}
	case ConfirmNative:
		if p.ConfirmCommit == "" {
			// A timer that is armed and never confirmed reverts every change this
			// product makes, a few minutes after making it. Refusing to start is far
			// kinder than letting an operator discover that one device at a time.
			return fmt.Errorf("driver %s: confirm is %q but no confirm_commit command is defined", d.Key, ConfirmNative)
		}
		if len(p.ConfirmEnter) == 0 && p.ConfirmBegin == "" {
			return fmt.Errorf("driver %s: confirm is %q but nothing arms the timer", d.Key, ConfirmNative)
		}
	default:
		return fmt.Errorf("driver %s: unknown confirm mode %q", d.Key, p.Confirm)
	}

	if len(p.Errors) == 0 {
		// Without these the executor cannot tell an accepted command from a refused
		// one, and a push would report success on a device that rejected every line.
		return fmt.Errorf("driver %s: push is enabled but no error patterns are defined", d.Key)
	}
	for _, pat := range p.Errors {
		re, err := regexp.Compile(pat)
		if err != nil {
			return fmt.Errorf("driver %s: bad push error pattern %q: %w", d.Key, pat, err)
		}
		p.compiledErrors = append(p.compiledErrors, re)
	}
	for _, pat := range p.Progress {
		re, err := regexp.Compile(pat)
		if err != nil {
			return fmt.Errorf("driver %s: bad push progress pattern %q: %w", d.Key, pat, err)
		}
		p.compiledProgress = append(p.compiledProgress, re)
	}
	if p.Proceed != "" {
		var err error
		if p.compiledProceed, err = regexp.Compile(p.Proceed); err != nil {
			return fmt.Errorf("driver %s: bad push proceed pattern %q: %w", d.Key, p.Proceed, err)
		}
	}
	return nil
}

func (r *Registry) reindex() {
	r.ordered = r.ordered[:0]
	for _, d := range r.drivers {
		r.ordered = append(r.ordered, d)
	}
	sort.Slice(r.ordered, func(i, j int) bool {
		if r.ordered[i].Match.Priority != r.ordered[j].Match.Priority {
			return r.ordered[i].Match.Priority > r.ordered[j].Match.Priority
		}
		return r.ordered[i].Key < r.ordered[j].Key
	})
}

// Identify picks the best driver for a device, falling back to "generic" so an
// unrecognised but SNMP-reachable device is still monitored rather than discarded.
func (r *Registry) Identify(sysObjectID, sysDescr string) *Driver {
	sysObjectID = strings.TrimPrefix(sysObjectID, ".")

	var best *Driver
	bestScore := 0
	for _, d := range r.ordered {
		if s, ok := d.score(sysObjectID, sysDescr); ok && s > bestScore {
			best, bestScore = d, s
		}
	}
	if best != nil {
		return best
	}
	return r.Get("generic")
}

// Get returns a driver by key, or the generic driver if absent.
func (r *Registry) Get(key string) *Driver {
	if d, ok := r.drivers[key]; ok {
		return d
	}
	if d, ok := r.drivers["generic"]; ok {
		return d
	}
	return &Driver{Key: "generic", Vendor: "Unknown", DisplayName: "Generic SNMP"}
}

// All returns every loaded driver, highest priority first.
func (r *Registry) All() []*Driver { return r.ordered }

// Len reports how many drivers are loaded.
func (r *Registry) Len() int { return len(r.ordered) }

// Fingerprint identifies everything the loaded drivers say, whatever files it came from.
// Comments and the order of keys in a file make no difference.
func (r *Registry) Fingerprint() (string, error) {
	h := sha256.New()
	for _, key := range slices.Sorted(maps.Keys(r.drivers)) {
		b, err := yaml.Marshal(r.drivers[key])
		if err != nil {
			return "", fmt.Errorf("driver %s: %w", key, err)
		}
		fmt.Fprintf(h, "%q %d\n", key, len(b))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
