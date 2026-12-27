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
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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

	compiledVolatile []*regexp.Regexp
}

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
