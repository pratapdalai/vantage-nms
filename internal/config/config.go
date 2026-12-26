// Package config loads server configuration from a YAML file overlaid with
// environment variables. Environment always wins, so a container deployment needs no
// file at all.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the server's full configuration.
type Config struct {
	// Listen is the HTTP bind address for the API and UI.
	Listen string `yaml:"listen"`
	// DatabaseURL is the PostgreSQL DSN.
	DatabaseURL string `yaml:"database_url"`
	// LogLevel is debug|info|warn|error.
	LogLevel string `yaml:"log_level"`
	// LogFormat is text|json.
	LogFormat string `yaml:"log_format"`

	// KeyFile holds the local key-encryption key. Generated on first start if absent.
	KeyFile string `yaml:"key_file"`
	// SessionSecret signs session tokens. Generated and persisted beside KeyFile if empty.
	SessionSecret string `yaml:"session_secret"`

	// WebRoot serves the built UI from disk instead of the embedded bundle. Useful
	// during development; leave empty in production.
	WebRoot string `yaml:"web_root"`

	Poller    PollerConfig    `yaml:"poller"`
	Discovery DiscoveryConfig `yaml:"discovery"`
	Alerting  AlertingConfig  `yaml:"alerting"`
	Retention RetentionConfig `yaml:"retention"`

	// Bootstrap creates the first admin account on an empty install.
	BootstrapEmail    string `yaml:"bootstrap_email"`
	BootstrapPassword string `yaml:"bootstrap_password"`
}

// PollerConfig tunes metric collection.
type PollerConfig struct {
	// Workers is how many devices are polled concurrently.
	Workers int `yaml:"workers"`
	// Interval is how often the scheduler looks for due devices.
	Interval time.Duration `yaml:"interval"`
	// Timeout bounds a single device's poll.
	Timeout time.Duration `yaml:"timeout"`
	// BatchSize is the maximum devices claimed per scheduler tick.
	BatchSize int `yaml:"batch_size"`
	// Enabled allows running a server with polling disabled (API-only replica).
	Enabled bool `yaml:"enabled"`
}

// DiscoveryConfig tunes discovery.
type DiscoveryConfig struct {
	// Workers is how many addresses are probed concurrently.
	Workers int `yaml:"workers"`
	// ProbeTimeout bounds one SNMP identification attempt.
	ProbeTimeout time.Duration `yaml:"probe_timeout"`
	// MaxTargets caps the expansion of seed CIDRs, so a typo of /8 cannot
	// accidentally launch sixteen million probes.
	MaxTargets int `yaml:"max_targets"`
	// AllowLoopback permits discovery of 127.0.0.0/8. Off by default, since a
	// collector discovering itself is almost always a typo; turn it on to point the
	// collector at a simulated estate (see cmd/vantage-simnet) or a local agent.
	AllowLoopback bool `yaml:"allow_loopback"`
	Enabled       bool `yaml:"enabled"`
}

// AlertingConfig tunes rule evaluation.
type AlertingConfig struct {
	// Interval is how often rules are evaluated.
	Interval time.Duration `yaml:"interval"`
	// DataWindow is how far back a metric may be and still count as current.
	DataWindow time.Duration `yaml:"data_window"`
	// DependencySuppression turns topology-aware suppression on. Off only for
	// debugging; leaving it off reproduces the alert storms every incumbent suffers.
	DependencySuppression bool `yaml:"dependency_suppression"`
	// FlapWindow and FlapThreshold damp an alert that opens and closes repeatedly.
	FlapWindow    time.Duration `yaml:"flap_window"`
	FlapThreshold int           `yaml:"flap_threshold"`
	Enabled       bool          `yaml:"enabled"`

	// CollectorScope correlates a sudden, estate-wide loss of visibility into one
	// incident instead of one alert per device.
	CollectorScope CollectorScopeConfig `yaml:"collector_scope"`
}

// CollectorScopeConfig tunes the "we have probably lost our own vantage point" check.
//
// The thresholds are deliberately hard to reach. The failure mode to fear here is not
// a missed correlation -- that merely leaves the operator with the noise they have
// today -- but a real, large outage being explained away as a local problem. So this
// only speaks when the evidence cannot be a device fault: several parts of the estate
// that do not depend on one another going unseen at the same moment.
type CollectorScopeConfig struct {
	Enabled bool `yaml:"enabled"`

	// MinUnexplained is how many devices must be unseen with nothing failed above them
	// before this is considered at all. Two is a coincidence worth seeing separately;
	// a third independent cause in the same moment is the point where a common one
	// becomes the simpler explanation.
	MinUnexplained int `yaml:"min_unexplained"`

	// MinDevices stops a three-device lab from correlating its whole estate.
	MinDevices int `yaml:"min_devices"`

	// MinPercent is the share of the monitored estate that must be unseen. A real
	// outage is usually a region; losing the vantage point is usually everything.
	MinPercent int `yaml:"min_percent"`

	// SNMPWindow bounds how old an snmp.reachable sample may be and still be evidence,
	// so a device polled once long ago is not read as a live failure forever.
	SNMPWindow time.Duration `yaml:"snmp_window"`
}

// RetentionConfig controls how long raw samples are kept.
type RetentionConfig struct {
	// RawDays is the retention of raw samples, enforced by dropping whole partitions.
	RawDays int `yaml:"raw_days"`
	// PartitionsAhead is how many future daily partitions to pre-create.
	PartitionsAhead int `yaml:"partitions_ahead"`
}

// Default returns a configuration that is safe and useful out of the box.
func Default() Config {
	return Config{
		Listen:      ":8080",
		DatabaseURL: "",
		LogLevel:    "info",
		LogFormat:   "text",
		KeyFile:     "vantage-kek.key",
		Poller: PollerConfig{
			Workers:   64,
			Interval:  15 * time.Second,
			Timeout:   30 * time.Second,
			BatchSize: 500,
			Enabled:   true,
		},
		Discovery: DiscoveryConfig{
			Workers:      64,
			ProbeTimeout: 4 * time.Second,
			MaxTargets:   65536,
			Enabled:      true,
		},
		Alerting: AlertingConfig{
			Interval:              30 * time.Second,
			DataWindow:            10 * time.Minute,
			DependencySuppression: true,
			FlapWindow:            30 * time.Minute,
			FlapThreshold:         6,
			Enabled:               true,
			CollectorScope: CollectorScopeConfig{
				Enabled:        true,
				MinUnexplained: 3,
				MinDevices:     5,
				MinPercent:     60,
				SNMPWindow:     10 * time.Minute,
			},
		},
		Retention: RetentionConfig{
			RawDays:         90,
			PartitionsAhead: 3,
		},
	}
}

// Load reads an optional YAML file then applies environment overrides.
func Load(path string) (Config, error) {
	cfg := Default()

	if path != "" {
		body, err := os.ReadFile(path)
		if err != nil {
			if !os.IsNotExist(err) {
				return cfg, fmt.Errorf("read config %s: %w", path, err)
			}
		} else if err := yaml.Unmarshal(body, &cfg); err != nil {
			return cfg, fmt.Errorf("parse config %s: %w", path, err)
		}
	}

	envStr("VANTAGE_LISTEN", &cfg.Listen)
	envStr("VANTAGE_DATABASE_URL", &cfg.DatabaseURL)
	envStr("VANTAGE_LOG_LEVEL", &cfg.LogLevel)
	envStr("VANTAGE_LOG_FORMAT", &cfg.LogFormat)
	envStr("VANTAGE_KEY_FILE", &cfg.KeyFile)
	envStr("VANTAGE_SESSION_SECRET", &cfg.SessionSecret)
	envStr("VANTAGE_WEB_ROOT", &cfg.WebRoot)
	envStr("VANTAGE_BOOTSTRAP_EMAIL", &cfg.BootstrapEmail)
	envStr("VANTAGE_BOOTSTRAP_PASSWORD", &cfg.BootstrapPassword)

	envInt("VANTAGE_POLLER_WORKERS", &cfg.Poller.Workers)
	envBool("VANTAGE_POLLER_ENABLED", &cfg.Poller.Enabled)
	envDur("VANTAGE_POLLER_INTERVAL", &cfg.Poller.Interval)
	envDur("VANTAGE_POLLER_TIMEOUT", &cfg.Poller.Timeout)

	envInt("VANTAGE_DISCOVERY_WORKERS", &cfg.Discovery.Workers)
	envBool("VANTAGE_DISCOVERY_ENABLED", &cfg.Discovery.Enabled)
	envBool("VANTAGE_DISCOVERY_ALLOW_LOOPBACK", &cfg.Discovery.AllowLoopback)

	envDur("VANTAGE_ALERTING_INTERVAL", &cfg.Alerting.Interval)
	envBool("VANTAGE_ALERTING_ENABLED", &cfg.Alerting.Enabled)
	envBool("VANTAGE_DEPENDENCY_SUPPRESSION", &cfg.Alerting.DependencySuppression)
	envBool("VANTAGE_COLLECTOR_SCOPE", &cfg.Alerting.CollectorScope.Enabled)
	envInt("VANTAGE_COLLECTOR_SCOPE_MIN_UNEXPLAINED", &cfg.Alerting.CollectorScope.MinUnexplained)
	envInt("VANTAGE_COLLECTOR_SCOPE_MIN_DEVICES", &cfg.Alerting.CollectorScope.MinDevices)
	envInt("VANTAGE_COLLECTOR_SCOPE_MIN_PERCENT", &cfg.Alerting.CollectorScope.MinPercent)

	envInt("VANTAGE_RETENTION_RAW_DAYS", &cfg.Retention.RawDays)

	if cfg.DatabaseURL == "" {
		return cfg, fmt.Errorf("database_url is required " +
			"(set VANTAGE_DATABASE_URL or database_url in the config file)")
	}
	if cfg.Poller.Workers <= 0 {
		cfg.Poller.Workers = 1
	}
	if cfg.Discovery.Workers <= 0 {
		cfg.Discovery.Workers = 1
	}
	return cfg, nil
}

func envStr(key string, dst *string) {
	if v, ok := os.LookupEnv(key); ok {
		*dst = v
	}
}

func envInt(key string, dst *int) {
	if v, ok := os.LookupEnv(key); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			*dst = n
		}
	}
}

func envBool(key string, dst *bool) {
	if v, ok := os.LookupEnv(key); ok {
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			*dst = b
		}
	}
}

func envDur(key string, dst *time.Duration) {
	if v, ok := os.LookupEnv(key); ok {
		if d, err := time.ParseDuration(strings.TrimSpace(v)); err == nil {
			*dst = d
		}
	}
}
