package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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
