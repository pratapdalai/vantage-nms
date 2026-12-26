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
	// Source records where the definition came from, for support purposes.
	Source string `yaml:"-"`
}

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

	r.drivers[d.Key] = &d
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
