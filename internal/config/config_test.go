package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// TestTheShippedExampleActuallyLoads reads deploy/vantage.example.yaml through the
// real loader.
//
// This exists because yaml.v3 ignores keys it does not recognise. A typo in the
// example file -- `read_buffer_byte`, `communitites` -- parses as valid YAML, loads
// without error, and leaves the setting at its default. The operator then has a file
// that says one thing and a server doing another, and nothing anywhere reports the
// disagreement. So each section the example documents is asserted to have arrived.
func TestTheShippedExampleActuallyLoads(t *testing.T) {
	path := filepath.Join("..", "..", "deploy", "vantage.example.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("example config not found at %s", path)
	}

	// Load requires a database URL and the example deliberately ships a placeholder
	// one; the environment wins, so set it rather than editing the file.
	t.Setenv("VANTAGE_DATABASE_URL", "postgres://localhost/test")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("the shipped example does not load: %v", err)
	}

	// Values the example states explicitly. Each is checked against the file's own
	// number, not against Default(), or the test would pass on a file whose keys were
	// all misspelled.
	if got := cfg.Syslog.ReadBufferBytes; got != 8<<20 {
		t.Errorf("syslog.read_buffer_bytes = %d, want 8388608 as the example says", got)
	}
	if got := cfg.Syslog.MaxMessageBytes; got != 65536 {
		t.Errorf("syslog.max_message_bytes = %d, want 65536", got)
	}
	if got := cfg.Syslog.MaxTCPConns; got != 256 {
		t.Errorf("syslog.max_tcp_conns = %d, want 256", got)
	}
	if got := cfg.Ingest.QueueSize; got != 20000 {
		t.Errorf("ingest.queue_size = %d, want 20000", got)
	}
	if got := cfg.Ingest.FlushInterval; got != 2*time.Second {
		t.Errorf("ingest.flush_interval = %v, want 2s", got)
	}
	if got := cfg.Ingest.PerSourceRate; got != 50 {
		t.Errorf("ingest.per_source_rate = %v, want 50", got)
	}
	if got := cfg.Ingest.PerSourceBurst; got != 500 {
		t.Errorf("ingest.per_source_burst = %v, want 500", got)
	}
	if got := cfg.Ingest.MaxTrackedSources; got != 10000 {
		t.Errorf("ingest.max_tracked_sources = %d, want 10000", got)
	}
	if got := cfg.Ingest.ResolveNegativeTTL; got != 30*time.Second {
		t.Errorf("ingest.resolve_negative_ttl = %v, want 30s", got)
	}
	if got := cfg.Retention.EventDays; got != 180 {
		t.Errorf("retention.event_days = %d, want 180", got)
	}
	if got := cfg.Retention.ConfigVersions; got != 50 {
		t.Errorf("retention.config_versions = %d, want 50", got)
	}
	if got := cfg.Retention.BackupRunDays; got != 30 {
		t.Errorf("retention.backup_run_days = %d, want 30", got)
	}

	// The backup section, whose nested ssh block is the one place in this file where
	// the keys did NOT bind: SSHOptions shipped without yaml tags, so yaml.v3 matched
	// the lowercased field names and a file setting host_key_policy was parsed,
	// ignored, and left the collector trusting a key it had been told to pin. The
	// loader validates that key by name and refuses to start on a value it does not
	// recognise, which made the silence worse: the setting looked validated.
	if got := cfg.Backup.Interval; got != 24*time.Hour {
		t.Errorf("backup.interval = %v, want 24h as the example says", got)
	}
	if got := cfg.Backup.Workers; got != 4 {
		t.Errorf("backup.workers = %d, want 4", got)
	}
	if got := cfg.Backup.AfterChangeDelay; got != 5*time.Minute {
		t.Errorf("backup.after_change_delay = %v, want 5m", got)
	}
	if got := cfg.Backup.SSH.Port; got != 22 {
		t.Errorf("backup.ssh.port = %d, want 22", got)
	}
	if got := cfg.Backup.SSH.CommandTimeout; got != 180*time.Second {
		t.Errorf("backup.ssh.command_timeout = %v, want 180s", got)
	}
	if got := cfg.Backup.SSH.IdleTimeout; got != 1500*time.Millisecond {
		t.Errorf("backup.ssh.idle_timeout = %v, want 1500ms", got)
	}
	if got := cfg.Backup.SSH.HostKeyPolicy; got != "tofu" {
		t.Errorf("backup.ssh.host_key_policy = %q, want tofu", got)
	}

	// The notify section. base_url is the one that matters most for a value to have
	// actually bound: it is the address every delivered message links back to, and if
	// the key were misspelled the product would quietly fall back to no link at all --
	// a message with no way back into the product, with nothing reporting why.
	if got := cfg.Notify.Tick; got != 15*time.Second {
		t.Errorf("notify.tick = %v, want 15s as the example says", got)
	}
	if got := cfg.Notify.MaxAttempts; got != 5 {
		t.Errorf("notify.max_attempts = %d, want 5", got)
	}
	if got := cfg.Notify.BaseBackoff; got != 30*time.Second {
		t.Errorf("notify.base_backoff = %v, want 30s", got)
	}
	if got := cfg.Notify.MaxBackoff; got != 15*time.Minute {
		t.Errorf("notify.max_backoff = %v, want 15m", got)
	}
	if got := cfg.Notify.BaseURL; got != "https://vantage.example.net" {
		t.Errorf("notify.base_url = %q, want the example's address", got)
	}
	if got := cfg.Notify.ReconcileWindow; got != 2*time.Hour {
		t.Errorf("notify.reconcile_window = %v, want 2h", got)
	}
	if got := cfg.Notify.StaleClaimAfter; got != 5*time.Minute {
		t.Errorf("notify.stale_claim_after = %v, want 5m", got)
	}
	if got := cfg.Retention.NotifyDays; got != 30 {
		t.Errorf("retention.notify_days = %d, want 30", got)
	}

	// The reporting section. max_rows is the one worth asserting by value: it is the
	// only thing standing between a capacity report over a large estate and a row per
	// interface per run, and a key that failed to bind would fall back to the same
	// 20000 the default carries -- so this reads as a pass either way unless the
	// example and the default are allowed to disagree. They are not, deliberately:
	// tick and timeout below differ from nothing, and report_days does not.
	if got := cfg.Reporting.Tick; got != 5*time.Minute {
		t.Errorf("reporting.tick = %v, want 5m as the example says", got)
	}
	if got := cfg.Reporting.Timeout; got != 10*time.Minute {
		t.Errorf("reporting.timeout = %v, want 10m", got)
	}
	if got := cfg.Reporting.MaxRows; got != 20000 {
		t.Errorf("reporting.max_rows = %d, want 20000", got)
	}
	if cfg.Reporting.Enabled {
		t.Error("reporting.enabled is true in the shipped example; the scheduler must " +
			"be something an operator turns on for exactly one node")
	}
	if got := cfg.Retention.ReportDays; got != 730 {
		t.Errorf("retention.report_days = %d, want 730 -- a report outlives its samples, "+
			"which is the only reason it is evidence", got)
	}

	// The push section. Two of these are not ordinary assertions about key binding.
	//
	// enabled MUST be false. It is the only setting in this file that makes the product
	// write to a network, and an example that shipped with it on would turn a copied
	// config into a collector with a privileged account and permission to use it.
	//
	// max_devices MUST bind, because the one in the example is lower than nothing and
	// the server's own cap is 500. A key that failed to bind would leave a change
	// covering five hundred devices looking approved by a file that said a hundred.
	if cfg.Push.Enabled {
		t.Error("push.enabled is true in the shipped example; this is the one switch " +
			"that lets the product write to a network, and copying the example must " +
			"never be how somebody turns it on")
	}
	if got := cfg.Push.Tick; got != 10*time.Second {
		t.Errorf("push.tick = %v, want 10s as the example says", got)
	}
	if got := cfg.Push.Jobs; got != 2 {
		t.Errorf("push.jobs = %d, want 2", got)
	}
	if got := cfg.Push.Timeout; got != 10*time.Minute {
		t.Errorf("push.timeout = %v, want 10m", got)
	}
	if got := cfg.Push.MaxDevices; got != 100 {
		t.Errorf("push.max_devices = %d, want 100 -- the example deliberately sits "+
			"below the server's own cap, so this value binding is the whole point", got)
	}
	if cfg.Push.FourEyes {
		t.Error("push.four_eyes is true in the shipped example; a two-person rule " +
			"needs two people on shift, so it is opt-in")
	}
	if got := cfg.Retention.PushDays; got != 1095 {
		t.Errorf("retention.push_days = %d, want 1095 -- the longest retention in the "+
			"file, because it is the only record of who changed a network", got)
	}

	// Compliance. These equal the defaults, so they prove the example is not
	// contradicting itself rather than that the keys bind; see
	// TestTheComplianceKeysBind for that.
	if !cfg.Compliance.Enabled {
		t.Error("the example turns the compliance sweep off; it touches no device and ships on")
	}
	if got := cfg.Compliance.SweepInterval; got != 10*time.Minute {
		t.Errorf("compliance.sweep_interval = %v, want 10m as the example says", got)
	}
	if got := cfg.Retention.ComplianceRunDays; got != 30 {
		t.Errorf("retention.compliance_run_days = %d, want 30", got)
	}
}

// TestTheExampleDoesNotOpenAnUnauthenticatedPort guards the default that matters.
//
// Ports 514 and 162 accept unauthenticated UDP that writes into the event store. If a
// future edit flips either of these to true, every deployment that copies the example
// opens those ports without deciding to -- and the trap listener with no communities
// configured would refuse everything, so the symptom would be an open port receiving
// nothing, which looks like a product bug rather than a security posture.
func TestTheExampleDoesNotOpenAnUnauthenticatedPort(t *testing.T) {
	path := filepath.Join("..", "..", "deploy", "vantage.example.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("example config not found at %s", path)
	}
	t.Setenv("VANTAGE_DATABASE_URL", "postgres://localhost/test")

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Syslog.Enabled {
		t.Error("the example enables the syslog listener; it must be opt-in")
	}
	if cfg.Trap.Enabled {
		t.Error("the example enables the trap listener; it must be opt-in")
	}
	if cfg.Trap.AcceptAnyCommunity {
		t.Error("the example turns off the community check")
	}
	if len(cfg.Trap.Communities) != 0 {
		t.Error("the example ships a working trap community; it must be blank")
	}

	// Configuration backup is the same decision one step further on: it logs in to
	// every device with a privileged account and stores what it reads, and one running
	// configuration carries the enable secret, every local account's hash and every
	// community and key on the box. Creating that table is the operator's decision.
	if cfg.Backup.Enabled {
		t.Error("the example enables configuration backup; it must be opt-in")
	}
	if cfg.Backup.SSH.LegacyAlgorithms {
		t.Error("the example turns on the legacy SSH algorithms; they weaken the collector's own connections")
	}
	if cfg.Backup.SSH.HostKeyPolicy == "insecure" {
		t.Error("the example turns off host key checking")
	}

	// Notifications are outbound rather than a listening port, but the guard on where
	// they may point is the same kind of decision. This product sits in a management
	// VLAN that reaches every device's control plane, so a channel's URL is a
	// request-forgery primitive aimed at the most privileged position in the estate.
	// An example that ships the guard relaxed hands that to every deployment that
	// copies it.
	if cfg.Notify.Enabled {
		t.Error("the example enables notification delivery; it must be opt-in")
	}
	if cfg.Notify.AllowPrivateTargets {
		t.Error("the example permits private notification targets; that is the operator's decision")
	}
	if len(cfg.Notify.AllowHosts) != 0 {
		t.Error("the example ships a host on the notification allow-list; it must be blank")
	}
}

// TestDefaultsDoNotOpenAnUnauthenticatedPort is the same guard for a deployment with
// no configuration file at all, which is the container case.
func TestDefaultsDoNotOpenAnUnauthenticatedPort(t *testing.T) {
	d := Default()
	if d.Syslog.Enabled || d.Trap.Enabled {
		t.Error("push listeners must be off by default")
	}
	if d.Trap.AcceptAnyCommunity {
		t.Error("the community check must be on by default")
	}
	if len(d.Trap.Communities) != 0 {
		t.Error("no community may be accepted by default")
	}
}

func TestEnvironmentOverridesTheFile(t *testing.T) {
	// The documented contract is that environment always wins, so a container
	// deployment needs no file. The trap community list is the one setting that
	// decides whether the listener is safe, and a sequence cannot be expressed in an
	// environment variable -- so it is read as a comma-separated list, and that
	// parsing is worth pinning.
	t.Setenv("VANTAGE_DATABASE_URL", "postgres://localhost/test")
	t.Setenv("VANTAGE_TRAP_ENABLED", "true")
	t.Setenv("VANTAGE_TRAP_COMMUNITIES", " alpha , beta ,, gamma ")
	t.Setenv("VANTAGE_SYSLOG_ENABLED", "true")
	t.Setenv("VANTAGE_INGEST_PER_SOURCE_RATE", "7.5")

	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}

	if !cfg.Trap.Enabled || !cfg.Syslog.Enabled {
		t.Error("the environment did not enable the listeners")
	}
	want := []string{"alpha", "beta", "gamma"}
	if len(cfg.Trap.Communities) != len(want) {
		t.Fatalf("communities = %v, want %v -- an empty entry between commas became a "+
			"zero-length community, which would match a sender that sent none", cfg.Trap.Communities, want)
	}
	for i, w := range want {
		if cfg.Trap.Communities[i] != w {
			t.Errorf("community %d = %q, want %q (whitespace must be trimmed)", i, cfg.Trap.Communities[i], w)
		}
	}
	if cfg.Ingest.PerSourceRate != 7.5 {
		t.Errorf("per_source_rate = %v, want 7.5", cfg.Ingest.PerSourceRate)
	}
}

// TestTheBackupSSHKeysBind pins the keys of the one block whose example values all
// happen to equal the defaults, which is why the example-loads test above cannot see
// whether they bound at all.
//
// SSHOptions shipped without yaml tags. yaml.v3 then matches the lowercased field name
// -- "hostkeypolicy" -- so a file saying `host_key_policy: strict` parsed cleanly, was
// ignored, and left the collector recording whatever key a device presented. The
// loader validates that key by its documented name and refuses to start on a value it
// does not recognise, so the setting looked more checked than it was. Every value here
// differs from the default on purpose.
func TestTheBackupSSHKeysBind(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vantage.yaml")
	body := `
database_url: "postgres://localhost/test"
backup:
  enabled: true
  interval: 6h
  workers: 9
  batch_size: 33
  after_change_delay: 90s
  follow_change_events: false
  ssh:
    port: 2222
    connect_timeout: 7s
    command_timeout: 42s
    idle_timeout: 250ms
    host_key_policy: strict
    legacy_algorithms: true
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("a file setting every backup key does not load: %v", err)
	}

	checks := []struct {
		name string
		got  any
		want any
	}{
		{"backup.enabled", cfg.Backup.Enabled, true},
		{"backup.interval", cfg.Backup.Interval, 6 * time.Hour},
		{"backup.workers", cfg.Backup.Workers, 9},
		{"backup.batch_size", cfg.Backup.BatchSize, 33},
		{"backup.after_change_delay", cfg.Backup.AfterChangeDelay, 90 * time.Second},
		{"backup.follow_change_events", cfg.Backup.FollowChangeEvents, false},
		{"backup.ssh.port", cfg.Backup.SSH.Port, 2222},
		{"backup.ssh.connect_timeout", cfg.Backup.SSH.ConnectTimeout, 7 * time.Second},
		{"backup.ssh.command_timeout", cfg.Backup.SSH.CommandTimeout, 42 * time.Second},
		{"backup.ssh.idle_timeout", cfg.Backup.SSH.IdleTimeout, 250 * time.Millisecond},
		{"backup.ssh.host_key_policy", cfg.Backup.SSH.HostKeyPolicy, "strict"},
		{"backup.ssh.legacy_algorithms", cfg.Backup.SSH.LegacyAlgorithms, true},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v -- the key did not bind", c.name, c.got, c.want)
		}
	}
}

// TestAMistypedHostKeyPolicyRefusesToStart is the other half of the same concern. A
// policy the server does not recognise must stop it, not fall back to a default: an
// operator who wrote "pin" or "struct" asked for key checking and would otherwise get
// trust-on-first-use while believing otherwise.
func TestAMistypedHostKeyPolicyRefusesToStart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vantage.yaml")
	body := "database_url: \"postgres://localhost/test\"\nbackup:\n  ssh:\n    host_key_policy: pinned\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("a host key policy of \"pinned\" was accepted; it must refuse to start")
	}
}

// TestABackupIntervalBelowTheFloorRefusesToStart guards the other direction. Every
// capture is an SSH login to a device, and a five-minute floor is already generous;
// an interval of seconds would mean the collector spends its life logging in, and on
// equipment that logs each login it would also fill the device's own log.
func TestABackupIntervalBelowTheFloorRefusesToStart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vantage.yaml")
	body := "database_url: \"postgres://localhost/test\"\nbackup:\n  enabled: true\n  interval: 30s\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("a 30s backup interval was accepted; the floor is 5m")
	}
}

// TestTheComplianceKeysBind pins the compliance section, whose example values all equal
// the defaults -- so the example-loads test cannot see whether any of them bound. Every
// value here differs from the default on purpose.
//
// `enabled: false` is the one that matters most. An operator who turned the sweep off
// and had the key ignored would have policies evaluated they had declined to have
// evaluated, and nothing would say so.
func TestTheComplianceKeysBind(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vantage.yaml")
	body := `
database_url: "postgres://localhost/test"
compliance:
  enabled: false
  sweep_interval: 47m
  poll_interval: 11s
  workers: 7
  batch_size: 41
retention:
  compliance_run_days: 12
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("a file setting every compliance key does not load: %v", err)
	}
	checks := []struct {
		name string
		got  any
		want any
	}{
		{"compliance.enabled", cfg.Compliance.Enabled, false},
		{"compliance.sweep_interval", cfg.Compliance.SweepInterval, 47 * time.Minute},
		{"compliance.poll_interval", cfg.Compliance.PollInterval, 11 * time.Second},
		{"compliance.workers", cfg.Compliance.Workers, 7},
		{"compliance.batch_size", cfg.Compliance.BatchSize, 41},
		{"retention.compliance_run_days", cfg.Retention.ComplianceRunDays, 12},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v -- the key did not bind", c.name, c.got, c.want)
		}
	}
}

// TestTheComplianceEnvironmentKeysBind is the same question for a container deployment,
// which has no file.
func TestTheComplianceEnvironmentKeysBind(t *testing.T) {
	t.Setenv("VANTAGE_DATABASE_URL", "postgres://localhost/test")
	t.Setenv("VANTAGE_COMPLIANCE_ENABLED", "false")
	t.Setenv("VANTAGE_COMPLIANCE_SWEEP_INTERVAL", "33m")
	t.Setenv("VANTAGE_COMPLIANCE_POLL_INTERVAL", "9s")
	t.Setenv("VANTAGE_COMPLIANCE_WORKERS", "5")

	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Compliance.Enabled {
		t.Error("VANTAGE_COMPLIANCE_ENABLED=false did not turn the sweep off")
	}
	if got := cfg.Compliance.SweepInterval; got != 33*time.Minute {
		t.Errorf("sweep interval = %v, want 33m", got)
	}
	if got := cfg.Compliance.PollInterval; got != 9*time.Second {
		t.Errorf("poll interval = %v, want 9s", got)
	}
	if got := cfg.Compliance.Workers; got != 5 {
		t.Errorf("workers = %d, want 5", got)
	}
}

// TestAComplianceIntervalBelowTheFloorRefusesToStart: refused, not clamped. A file that
// says five seconds and quietly gets thirty is a file whose author cannot find out why
// nothing happens at the rate they asked for.
func TestAComplianceIntervalBelowTheFloorRefusesToStart(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"a 5s sweep", "compliance:\n  sweep_interval: 5s\n"},
		{"a 100ms poll", "compliance:\n  poll_interval: 100ms\n"},
		{"negative workers", "compliance:\n  workers: -1\n"},
		{"a negative batch", "compliance:\n  batch_size: -5\n"},
		{"negative retention", "retention:\n  compliance_run_days: -1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "vantage.yaml")
			body := "database_url: \"postgres://localhost/test\"\n" + tc.body
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("%s was accepted", tc.name)
			}
		})
	}
}

func TestTrustedProxies(t *testing.T) {
	t.Setenv("VANTAGE_DATABASE_URL", "postgres://localhost/test")
	load := func(yaml string) (Config, error) {
		path := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	if cfg, err := load(""); err != nil || len(cfg.Server.TrustedProxies) != 0 {
		t.Errorf("by default %q are trusted, %v", cfg.Server.TrustedProxies, err)
	}
	cfg, err := load("server:\n  trusted_proxies: [10.0.0.4, 2001:db8::/64]\n")
	if err != nil || len(cfg.Server.TrustedProxies) != 2 {
		t.Errorf("got %q, %v", cfg.Server.TrustedProxies, err)
	}
	for _, bad := range []string{"[haproxy]", "[10.0.0.4, 0.0.0.0/0]", `[""]`, "10.0.0.4/99"} {
		if _, err := load("server:\n  trusted_proxies: " + bad + "\n"); err == nil {
			t.Errorf("%s: the server starts with it", bad)
		}
	}
	t.Setenv("VANTAGE_SERVER_TRUSTED_PROXIES", "10.0.0.5, 10.0.0.6")
	if cfg, err = load("server:\n  trusted_proxies: [10.0.0.4]\n"); err != nil || strings.Join(cfg.Server.TrustedProxies, " ") != "10.0.0.5 10.0.0.6" {
		t.Errorf("got %q, %v", cfg.Server.TrustedProxies, err)
	}
	t.Setenv("VANTAGE_SERVER_TRUSTED_PROXIES", "proxy.example.com")
	if _, err = load(""); err == nil || !strings.Contains(err.Error(), "server.trusted_proxies") || !strings.Contains(err.Error(), "proxy.example.com") {
		t.Errorf("the message does not say what is wrong where: %v", err)
	}
}

// The sample for several servers trusts its own proxy, at the address that it gives it.
func TestTheSampleForSeveralServersTrustsItsProxy(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "deploy", "docker-compose.ha.yml"))
	if err != nil {
		t.Skip(err)
	}
	type service struct {
		Environment map[string]string `yaml:"environment"`
		Networks    map[string]struct {
			Address string `yaml:"ipv4_address"`
		} `yaml:"networks"`
	}
	var file struct {
		Services map[string]service `yaml:"services"`
	}
	if err := yaml.Unmarshal(body, &file); err != nil {
		t.Fatal(err)
	}
	proxy := file.Services["proxy"].Networks["default"].Address
	for _, name := range []string{"vantage-a", "vantage-b"} {
		if got := file.Services[name].Environment["VANTAGE_SERVER_TRUSTED_PROXIES"]; proxy == "" || got != proxy {
			t.Errorf("%s trusts %q, and the proxy is at %q", name, got, proxy)
		}
	}
}
