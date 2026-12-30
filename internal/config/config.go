// Package config loads server configuration from a YAML file overlaid with
// environment variables. Environment always wins, so a container deployment needs no
// file at all.
package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pratapdalai/vantage-nms/internal/devconf"
	"github.com/pratapdalai/vantage-nms/internal/notify"
	"github.com/pratapdalai/vantage-nms/internal/reporting"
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

	// Backup retrieves device configurations over SSH. Off by default: it needs a
	// privileged credential on every device, and a product that starts logging in to
	// an operator's estate because it was installed has made that decision for them.
	Backup devconf.Config `yaml:"backup"`

	// Push WRITES to devices. The only subsystem here whose default is off for a
	// reason other than cost or noise: a monitoring product that can reconfigure the
	// estate the moment it is installed is one that was given that power without
	// anybody deciding it should have it. It reuses backup.ssh for the transport and
	// the same credentials, because it is the same connection to the same device --
	// there is no second place to get the host-key policy wrong.
	Push devconf.PushConfig `yaml:"push"`

	// Compliance evaluates standing policies against the configurations Backup stores.
	// On by default, unlike the two subsystems above, because it touches no device: it
	// reads what is already in the database and writes verdicts beside it. With no
	// policies defined it does nothing at all, and with Backup off it reports every
	// device as not assessed -- which is the truth, and a better first screen than an
	// empty one.
	Compliance devconf.ComplianceConfig `yaml:"compliance"`

	// Notify delivers alerts to chat, mail and paging. Off by default, for a reason
	// closer to the listeners below than to Backup: it makes this server issue outbound
	// requests to addresses an operator supplies, and the server sits where it can
	// reach every device's management plane. See internal/notify/guard.go.
	Notify notify.Config `yaml:"notify"`

	Reporting reporting.Config `yaml:"reporting"`

	// Syslog and Trap are the push listeners; Ingest is the shared pipeline behind
	// both. They are off by default: binding 514 and 162 is a decision with security
	// consequences on an unauthenticated protocol, and a product that opens those
	// ports because it was installed has made that decision for the operator.
	Syslog SyslogConfig `yaml:"syslog"`
	Trap   TrapConfig   `yaml:"trap"`
	Ingest IngestConfig `yaml:"ingest"`

	// Flow receives NetFlow, IPFIX and sFlow. Off by default for the reason the two
	// listeners above are: it opens a port without authentication.
	Flow FlowConfig `yaml:"flow"`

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

// SyslogConfig configures the syslog listeners.
type SyslogConfig struct {
	// Listen is the UDP bind address. Port 514 is privileged on Unix, so a
	// container either gets CAP_NET_BIND_SERVICE or maps a high port.
	Listen string `yaml:"listen"`
	// ListenTCP optionally accepts syslog over TCP. Empty disables it. TCP matters
	// for a message longer than a datagram, and because UDP discards silently under
	// load while TCP applies back-pressure the sender can at least observe.
	ListenTCP string `yaml:"listen_tcp"`

	// ReadBufferBytes is the kernel receive buffer requested for the UDP socket.
	// This is the most consequential number here: when the kernel buffer fills, the
	// kernel discards datagrams without telling the process, so the product loses
	// events during exactly the incident it exists to explain and the only symptom
	// is a gap nobody can see. Linux clamps the request to net.core.rmem_max, which
	// is why the listener logs what it was actually granted.
	ReadBufferBytes int `yaml:"read_buffer_bytes"`

	// MaxMessageBytes bounds one read. RFC 3164 caps a datagram at 1024 and RFC
	// 5424 requires receivers to accept at least 2048, but real senders exceed both,
	// and reading short corrupts the parse rather than merely truncating it.
	MaxMessageBytes int `yaml:"max_message_bytes"`

	// MaxTCPConns bounds concurrent TCP senders, so an unauthenticated port cannot
	// be used to exhaust file descriptors.
	MaxTCPConns int `yaml:"max_tcp_conns"`

	Enabled bool `yaml:"enabled"`
}

// TrapV3User is one SNMPv3 identity the trap listener accepts notifications from.
type TrapV3User struct {
	Username  string `yaml:"username"`
	AuthProto string `yaml:"auth_protocol"` // MD5, SHA, SHA224, SHA256, SHA384, SHA512
	AuthPass  string `yaml:"auth_password"`
	PrivProto string `yaml:"priv_protocol"` // DES, AES, AES192, AES256
	PrivPass  string `yaml:"priv_password"`
}

// TrapConfig configures the SNMP notification listener.
type TrapConfig struct {
	// Listen is the UDP bind address, conventionally :162.
	Listen string `yaml:"listen"`

	// Communities are the v1/v2c community strings accepted. Empty means no v1 or
	// v2c notification is accepted at all, which is the safe default: a listener
	// that accepts everything is an open door into the event store, and one that
	// accepts nothing is merely not yet configured.
	Communities []string `yaml:"communities"`

	// AcceptAnyCommunity disables the community check. It exists because a first
	// install against unfamiliar equipment sometimes has to see what is arriving
	// before it can know what to allow. It is warned about on every start, and the
	// events it admits are marked unauthenticated.
	AcceptAnyCommunity bool `yaml:"accept_any_community"`

	V3Users []TrapV3User `yaml:"v3_users"`

	Enabled bool `yaml:"enabled"`
}

// IngestConfig tunes the pipeline shared by both listeners.
type IngestConfig struct {
	// QueueSize is how many parsed events may wait for the writer. It is a burst
	// absorber, not a buffer: when it fills, events are dropped and counted, because
	// blocking a listener moves the loss into the kernel where nothing can see it.
	QueueSize int `yaml:"queue_size"`
	// BatchSize is the most events written in one COPY.
	BatchSize int `yaml:"batch_size"`
	// FlushInterval bounds how long a partial batch waits, which is the latency
	// between a device logging something and the UI showing it.
	FlushInterval time.Duration `yaml:"flush_interval"`

	// PerSourceRate is the sustained events per second accepted from one sender and
	// PerSourceBurst how far above it a short burst may go. The budget is per sender
	// deliberately: a switch in a reboot loop should lose its own events, not the
	// estate's.
	PerSourceRate  float64 `yaml:"per_source_rate"`
	PerSourceBurst float64 `yaml:"per_source_burst"`

	// MaxTrackedSources bounds the rate limiter's memory. The listeners are
	// unauthenticated, so the set of source addresses is attacker-controlled, and
	// without a cap a flood of spoofed sources would grow the map until the process
	// died -- turning a flood into an outage.
	MaxTrackedSources int `yaml:"max_tracked_sources"`

	// ResolveTTL is how long a sender-to-device mapping is cached, and
	// ResolveNegativeTTL how long an unknown address is remembered as unknown. The
	// negative cache matters more: a flood from an unresolved address would
	// otherwise re-query inventory once per message.
	ResolveTTL         time.Duration `yaml:"resolve_ttl"`
	ResolveNegativeTTL time.Duration `yaml:"resolve_negative_ttl"`
}

// FlowConfig configures the flow collector.
type FlowConfig struct {
	Enabled bool `yaml:"enabled"`
	// Listen are the UDP bind addresses. Which format a datagram is in is read from the
	// datagram, so any of them takes all four; there are three because devices come with
	// three different ports filled in.
	Listen []string `yaml:"listen"`

	// ReadBufferBytes is the kernel receive buffer requested for each socket. See
	// SyslogConfig.ReadBufferBytes: the same clamp applies, and here it matters more,
	// because a router sends its flows in bursts.
	ReadBufferBytes int `yaml:"read_buffer_bytes"`
	// QueueSize is how many datagrams may wait to be read.
	QueueSize int `yaml:"queue_size"`
	// PerSourceRate and PerSourceBurst bound the datagrams a second accepted from one
	// exporter, so that one gone wrong loses its own and not everybody's. A datagram holds
	// about thirty flows.
	PerSourceRate  float64 `yaml:"per_source_rate"`
	PerSourceBurst float64 `yaml:"per_source_burst"`

	// FlushInterval is how often what has been added up is written.
	FlushInterval time.Duration `yaml:"flush_interval"`
	// SendersInterval is how often the addresses that data is accepted from are read from
	// inventory, and so how long a new device waits.
	SendersInterval time.Duration `yaml:"senders_interval"`

	// MaxConversations is how many conversations of one device are kept apart in memory
	// between two writes, and KeepPerFlush how many of those get a row for each minute,
	// largest first. In both, a conversation counts once for every minute that it lasted. The
	// traffic of the rest is added up without its addresses, so totals stay complete.
	MaxConversations int `yaml:"max_conversations"`
	KeepPerFlush     int `yaml:"keep_per_flush"`
	// KeepPerHour is the same for the hourly table, which is the one that is kept.
	KeepPerHour int `yaml:"keep_per_hour"`
}

// RetentionConfig controls how long raw samples are kept.
type RetentionConfig struct {
	// RawDays is the retention of raw samples, enforced by dropping whole partitions.
	RawDays int `yaml:"raw_days"`
	// PartitionsAhead is how many future daily partitions to pre-create.
	PartitionsAhead int `yaml:"partitions_ahead"`
	// EventDays is the retention of received events, kept separately from RawDays
	// because the two age differently: a metric sample loses value once it has been
	// rolled up, whereas an event is evidence and the question it answers -- "what
	// did this device say before it failed" -- is usually asked long afterwards.
	EventDays int `yaml:"event_days"`

	// FlowDays is how long conversations are kept to the minute, and FlowHourDays how long
	// they are kept to the hour. The first is by far the larger table.
	FlowDays     int `yaml:"flow_days"`
	FlowHourDays int `yaml:"flow_hour_days"`

	// ConfigVersions is how many configuration versions to keep per device and kind.
	// Counted rather than aged because the question a history answers is "what did this
	// look like before the last few changes", and on a stable device the last fifty
	// changes may span years.
	ConfigVersions int `yaml:"config_versions"`
	// ConfigDays additionally drops versions older than this. Zero means no age limit,
	// which is the default: a configuration is small, and the one from before the
	// outage last winter is exactly the one somebody will want.
	ConfigDays int `yaml:"config_days"`
	// BackupRunDays is the retention of backup ATTEMPT records -- one per device per
	// day whether anything changed or not. These are the noisiest table in the product
	// and, unlike a version, an old attempt answers no question once the device's
	// standing position has moved on.
	BackupRunDays int `yaml:"backup_run_days"`
	// NotifyDays is the retention of delivered notifications and the delivery log.
	// Pending ones are never pruned whatever this says: a message still owed is still
	// owed, and ageing it out would discharge the obligation silently.
	NotifyDays int `yaml:"notify_days"`
	// ReportDays is how long a finished report run is kept. Longer than the samples it
	// was built from, on purpose: the point of storing a run is that the figure
	// survives the measurements, so that an availability number quoted in November can
	// still be produced in March when the raw samples are long gone.
	ReportDays int `yaml:"report_days"`

	// PushDays is how long the record of a configuration change is kept. The longest
	// retention in the product by default, and deliberately: every other table here
	// records something the network did, and this one records something we did to it.
	// "Who changed this, and what did they change it from" is a question that gets
	// asked years later, usually by somebody who was not there.
	PushDays int `yaml:"push_days"`

	// ComplianceRunDays is how long the log of compliance sweeps is kept. Only the log:
	// the verdicts are a standing position with no age, the daily posture history is
	// kept for as long as its policy exists, and waivers for as long as their policy and device. This is the
	// record that a sweep ran and what it changed, which is worth a month and not more.
	ComplianceRunDays int `yaml:"compliance_run_days"`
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
			EventDays:       180,
			FlowDays:        7,
			FlowHourDays:    90,
			ConfigVersions:  50,
			ConfigDays:      0,
			BackupRunDays:   30,
			NotifyDays:      30,
			ReportDays:      730,
			PushDays:        1095,

			ComplianceRunDays: 30,
		},
		Backup:     devconf.DefaultConfig(),
		Push:       devconf.DefaultPushConfig(),
		Compliance: devconf.DefaultComplianceConfig(),
		Notify:     notify.DefaultConfig(),
		Reporting:  reporting.DefaultConfig(),
		Syslog: SyslogConfig{
			Listen: ":514",
			// 8 MiB: enough to ride out a multi-second burst at tens of thousands of
			// messages a second, and small enough that an OS will usually grant it.
			ReadBufferBytes: 8 << 20,
			MaxMessageBytes: 64 << 10,
			MaxTCPConns:     256,
			Enabled:         false,
		},
		Trap: TrapConfig{
			Listen:  ":162",
			Enabled: false,
		},
		Ingest: IngestConfig{
			QueueSize:         20000,
			BatchSize:         500,
			FlushInterval:     2 * time.Second,
			PerSourceRate:     50,
			PerSourceBurst:    500,
			MaxTrackedSources: 10000,
			ResolveTTL:        5 * time.Minute,
			// Short, because the commonest reason an address is unknown is that the
			// device is being added right now, and an operator who has just adopted
			// a sender should not wait five minutes to see it resolve.
			ResolveNegativeTTL: 30 * time.Second,
		},
		Flow: FlowConfig{
			// NetFlow, IPFIX and sFlow, in that order.
			Listen:           []string{":2055", ":4739", ":6343"},
			ReadBufferBytes:  8 << 20,
			QueueSize:        8192,
			PerSourceRate:    5000,
			PerSourceBurst:   20000,
			FlushInterval:    30 * time.Second,
			SendersInterval:  30 * time.Second,
			MaxConversations: 100000,
			KeepPerFlush:     5000,
			KeepPerHour:      1000,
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
	envInt("VANTAGE_RETENTION_EVENT_DAYS", &cfg.Retention.EventDays)
	envInt("VANTAGE_RETENTION_FLOW_DAYS", &cfg.Retention.FlowDays)
	envInt("VANTAGE_RETENTION_FLOW_HOUR_DAYS", &cfg.Retention.FlowHourDays)
	envInt("VANTAGE_RETENTION_CONFIG_VERSIONS", &cfg.Retention.ConfigVersions)
	envInt("VANTAGE_RETENTION_CONFIG_DAYS", &cfg.Retention.ConfigDays)

	envBool("VANTAGE_BACKUP_ENABLED", &cfg.Backup.Enabled)
	envDur("VANTAGE_BACKUP_INTERVAL", &cfg.Backup.Interval)
	envInt("VANTAGE_BACKUP_WORKERS", &cfg.Backup.Workers)
	envInt("VANTAGE_BACKUP_SSH_PORT", &cfg.Backup.SSH.Port)
	envStr("VANTAGE_BACKUP_HOST_KEY_POLICY", &cfg.Backup.SSH.HostKeyPolicy)
	envBool("VANTAGE_BACKUP_LEGACY_SSH", &cfg.Backup.SSH.LegacyAlgorithms)
	envBool("VANTAGE_BACKUP_FOLLOW_CHANGE_EVENTS", &cfg.Backup.FollowChangeEvents)

	envBool("VANTAGE_NOTIFY_ENABLED", &cfg.Notify.Enabled)
	envDur("VANTAGE_NOTIFY_TICK", &cfg.Notify.Tick)
	envInt("VANTAGE_NOTIFY_WORKERS", &cfg.Notify.Workers)
	envInt("VANTAGE_NOTIFY_MAX_ATTEMPTS", &cfg.Notify.MaxAttempts)
	envStr("VANTAGE_NOTIFY_BASE_URL", &cfg.Notify.BaseURL)
	envBool("VANTAGE_NOTIFY_ALLOW_PRIVATE_TARGETS", &cfg.Notify.AllowPrivateTargets)
	// Comma separated. Needed as an environment key and not only a file key because a
	// container deployment has no file, and because the one case this list exists for --
	// a notification sink on the same host -- is commonest exactly there.
	envList("VANTAGE_NOTIFY_ALLOW_HOSTS", &cfg.Notify.AllowHosts)

	envBool("VANTAGE_PUSH_ENABLED", &cfg.Push.Enabled)
	envBool("VANTAGE_PUSH_FOUR_EYES", &cfg.Push.FourEyes)
	envInt("VANTAGE_PUSH_MAX_DEVICES", &cfg.Push.MaxDevices)
	envDur("VANTAGE_PUSH_TIMEOUT", &cfg.Push.Timeout)
	envStr("VANTAGE_PUSH_ANNOUNCE_CHANNEL", &cfg.Push.AnnounceChannel)

	envBool("VANTAGE_COMPLIANCE_ENABLED", &cfg.Compliance.Enabled)
	envDur("VANTAGE_COMPLIANCE_SWEEP_INTERVAL", &cfg.Compliance.SweepInterval)
	envDur("VANTAGE_COMPLIANCE_POLL_INTERVAL", &cfg.Compliance.PollInterval)
	envInt("VANTAGE_COMPLIANCE_WORKERS", &cfg.Compliance.Workers)
	envDur("VANTAGE_COMPLIANCE_MAX_CONFIG_AGE", &cfg.Compliance.MaxConfigAge)

	envBool("VANTAGE_REPORTING_ENABLED", &cfg.Reporting.Enabled)
	envDur("VANTAGE_REPORTING_TICK", &cfg.Reporting.Tick)
	envDur("VANTAGE_REPORTING_TIMEOUT", &cfg.Reporting.Timeout)
	envInt("VANTAGE_REPORTING_MAX_ROWS", &cfg.Reporting.MaxRows)
	envDur("VANTAGE_REPORTING_SLA_TICK", &cfg.Reporting.SLATick)

	envBool("VANTAGE_SYSLOG_ENABLED", &cfg.Syslog.Enabled)
	envStr("VANTAGE_SYSLOG_LISTEN", &cfg.Syslog.Listen)
	envStr("VANTAGE_SYSLOG_LISTEN_TCP", &cfg.Syslog.ListenTCP)
	envInt("VANTAGE_SYSLOG_READ_BUFFER", &cfg.Syslog.ReadBufferBytes)

	envBool("VANTAGE_TRAP_ENABLED", &cfg.Trap.Enabled)
	envStr("VANTAGE_TRAP_LISTEN", &cfg.Trap.Listen)
	envBool("VANTAGE_TRAP_ACCEPT_ANY_COMMUNITY", &cfg.Trap.AcceptAnyCommunity)
	// A comma-separated list, because a container deployment has no way to express a
	// YAML sequence in an environment variable and would otherwise need a config file
	// for the one setting that decides whether the listener is safe.
	envList("VANTAGE_TRAP_COMMUNITIES", &cfg.Trap.Communities)

	envInt("VANTAGE_INGEST_QUEUE_SIZE", &cfg.Ingest.QueueSize)
	envFloat("VANTAGE_INGEST_PER_SOURCE_RATE", &cfg.Ingest.PerSourceRate)
	envFloat("VANTAGE_INGEST_PER_SOURCE_BURST", &cfg.Ingest.PerSourceBurst)

	envBool("VANTAGE_FLOW_ENABLED", &cfg.Flow.Enabled)
	envList("VANTAGE_FLOW_LISTEN", &cfg.Flow.Listen)
	envInt("VANTAGE_FLOW_READ_BUFFER", &cfg.Flow.ReadBufferBytes)
	envInt("VANTAGE_FLOW_QUEUE_SIZE", &cfg.Flow.QueueSize)
	envFloat("VANTAGE_FLOW_PER_SOURCE_RATE", &cfg.Flow.PerSourceRate)
	envFloat("VANTAGE_FLOW_PER_SOURCE_BURST", &cfg.Flow.PerSourceBurst)
	envDur("VANTAGE_FLOW_FLUSH_INTERVAL", &cfg.Flow.FlushInterval)
	envDur("VANTAGE_FLOW_SENDERS_INTERVAL", &cfg.Flow.SendersInterval)
	envInt("VANTAGE_FLOW_MAX_CONVERSATIONS", &cfg.Flow.MaxConversations)
	envInt("VANTAGE_FLOW_KEEP_PER_FLUSH", &cfg.Flow.KeepPerFlush)
	envInt("VANTAGE_FLOW_KEEP_PER_HOUR", &cfg.Flow.KeepPerHour)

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
	// A mistyped host-key policy falls through to trust-on-first-use, which is the safe
	// direction, but silently: an operator who wrote "insecure " with a trailing space
	// to reach some old equipment would find it still refusing and no reason given. So
	// this is refused at start rather than defaulted.
	switch cfg.Backup.SSH.HostKeyPolicy {
	case "", devconf.HostKeyTOFU, devconf.HostKeyStrict, devconf.HostKeyInsecure:
	default:
		return cfg, fmt.Errorf("backup.ssh.host_key_policy is %q; it must be %s, %s or %s",
			cfg.Backup.SSH.HostKeyPolicy,
			devconf.HostKeyTOFU, devconf.HostKeyStrict, devconf.HostKeyInsecure)
	}
	if cfg.Backup.SSH.HostKeyPolicy == "" {
		cfg.Backup.SSH.HostKeyPolicy = devconf.HostKeyTOFU
	}
	// A notification endpoint is somebody else's server, and the tick is how often this
	// product may knock on it. A floor exists because the failure is not local: a tick
	// of one second against a channel whose endpoint is down is a request a second,
	// which is indistinguishable from an attack from the far end's point of view and
	// gets the deployment's address blocked by the vendor.
	if cfg.Notify.Enabled && cfg.Notify.Tick > 0 && cfg.Notify.Tick < time.Second {
		return cfg, fmt.Errorf("notify.tick is %s; the floor is 1s, because the tick is "+
			"how often this product knocks on somebody else's endpoint", cfg.Notify.Tick)
	}
	if cfg.Notify.MaxAttempts < 0 {
		return cfg, fmt.Errorf("notify.max_attempts is %d; it cannot be negative",
			cfg.Notify.MaxAttempts)
	}
	if cfg.Notify.BaseURL != "" {
		u, err := url.Parse(cfg.Notify.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			// A malformed base URL is not cosmetic: it is pasted into every message as
			// the link back, and a broken link in a page at 3am teaches the reader that
			// the links do not work.
			return cfg, fmt.Errorf("notify.base_url is %q; it must be an absolute "+
				"http or https URL, because it is the link in every message",
				cfg.Notify.BaseURL)
		}
	}

	// A report is a heavy query against the same database the collectors are writing
	// to, so the floor is about what else is running rather than about the report: a
	// scheduler waking every few seconds to ask whether a daily report is due costs
	// more than the report.
	if cfg.Reporting.Enabled && cfg.Reporting.Tick > 0 && cfg.Reporting.Tick < time.Minute {
		return cfg, fmt.Errorf("reporting.tick is %s; the floor is 1m, and the finest "+
			"schedule a report can have is daily", cfg.Reporting.Tick)
	}
	if cfg.Reporting.Timeout > 0 && cfg.Reporting.Timeout < 10*time.Second {
		// Below this a report over a long window fails on the clock rather than on
		// anything wrong with it, and the operator is told the wrong thing.
		return cfg, fmt.Errorf("reporting.timeout is %s; a report over a long window "+
			"legitimately takes longer than that", cfg.Reporting.Timeout)
	}
	if cfg.Flow.Enabled && len(cfg.Flow.Listen) == 0 {
		return cfg, fmt.Errorf("flow.enabled is true but flow.listen is empty; " +
			"there is nothing to receive flow data on")
	}
	// The hour a flow is counted in can be the one before last, and has to be added up from
	// its minutes before those are dropped.
	if cfg.Retention.FlowDays == 1 {
		return cfg, fmt.Errorf("retention.flow_days is 1; the floor is 2, because the hourly " +
			"figures are made from the minutes")
	}
	if cfg.Retention.FlowDays < 0 || cfg.Retention.FlowHourDays < 0 {
		return cfg, fmt.Errorf("retention.flow_days and retention.flow_hour_days cannot be negative")
	}
	if cfg.Retention.ReportDays < 0 {
		return cfg, fmt.Errorf("retention.report_days is %d; it cannot be negative",
			cfg.Retention.ReportDays)
	}

	if cfg.Backup.Interval > 0 && cfg.Backup.Interval < 5*time.Minute {
		return cfg, fmt.Errorf("backup.interval is %s; the floor is 5m, because a "+
			"configuration read holds an interactive session open on the device",
			cfg.Backup.Interval)
	}

	// Pushing without the ability to read a configuration back is the one combination
	// this product refuses outright. A push is verified by capturing the configuration
	// afterwards and comparing it with what was intended; with the backup subsystem off
	// there is nothing to capture with, and every change would be recorded as
	// "unverified" -- which is to say the product would be writing to a production
	// estate and unable to say what it had done. Refused at startup rather than
	// discovered one device at a time.
	if cfg.Push.Enabled && !cfg.Backup.Enabled {
		return cfg, fmt.Errorf("push.enabled is true but backup.enabled is false; a " +
			"configuration change is verified by reading the configuration back, so " +
			"pushing without the backup subsystem would mean changing devices and " +
			"being unable to say what state they ended in")
	}
	if cfg.Push.MaxDevices < 0 {
		return cfg, fmt.Errorf("push.max_devices is %d; it cannot be negative",
			cfg.Push.MaxDevices)
	}
	if cfg.Push.Timeout > 0 && cfg.Push.Timeout < time.Minute {
		// Three sessions, a capture at each end and a configuration load in the middle.
		// A minute is not a budget for that, and a timeout that fires mid-push is the
		// one failure mode the whole design is arranged to avoid.
		return cfg, fmt.Errorf("push.timeout is %s; the floor is 1m, because one device "+
			"means a capture, a configuration session, a reconnection and a second capture",
			cfg.Push.Timeout)
	}
	if cfg.Retention.PushDays < 0 {
		return cfg, fmt.Errorf("retention.push_days is %d; it cannot be negative",
			cfg.Retention.PushDays)
	}

	// Refused rather than clamped. The service clamps too, as a floor under anything
	// that reaches it another way, but a file that says 5s and silently gets 30s is a
	// file whose author will spend an afternoon working out why nothing is happening
	// at the rate they asked for.
	if d := cfg.Compliance.SweepInterval; d != 0 && d < 30*time.Second {
		return cfg, fmt.Errorf("compliance.sweep_interval is %s; the floor is 30s. A sweep "+
			"is also run about half a minute after a configuration changes, so a short interval "+
			"buys nothing but load", d)
	}
	if d := cfg.Compliance.PollInterval; d != 0 && d < time.Second {
		return cfg, fmt.Errorf("compliance.poll_interval is %s; the floor is 1s", d)
	}
	if d := cfg.Compliance.MaxConfigAge; d < 0 {
		return cfg, fmt.Errorf("compliance.max_config_age is %s; it cannot be negative", d)
	}
	if cfg.Compliance.Workers < 0 || cfg.Compliance.BatchSize < 0 {
		return cfg, fmt.Errorf("compliance.workers and compliance.batch_size cannot be negative")
	}
	if cfg.Retention.ComplianceRunDays < 0 {
		return cfg, fmt.Errorf("retention.compliance_run_days is %d; it cannot be negative",
			cfg.Retention.ComplianceRunDays)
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

func envFloat(key string, dst *float64) {
	if v, ok := os.LookupEnv(key); ok {
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			*dst = f
		}
	}
}

// envList reads a comma-separated list, dropping empty entries so that a trailing
// comma does not become a zero-length community that matches a sender which sent none.
func envList(key string, dst *[]string) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return
	}
	var out []string
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	*dst = out
}

func envDur(key string, dst *time.Duration) {
	if v, ok := os.LookupEnv(key); ok {
		if d, err := time.ParseDuration(strings.TrimSpace(v)); err == nil {
			*dst = d
		}
	}
}
