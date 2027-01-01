package notify

import "time"

// Config configures delivery.
type Config struct {
	// Enabled turns the dispatcher on. Off by default, like configuration backup and
	// for the same reason: it needs credentials nobody has supplied yet, and a
	// subsystem that starts up and immediately logs failures against endpoints that do
	// not exist teaches the operator to ignore its log.
	Enabled bool `yaml:"enabled"`

	// Tick is how often the dispatcher looks for due messages. Short, because this is
	// the latency floor for a page: an alert that fires just after a tick waits this
	// long before anyone hears about it, on top of its grouping window.
	Tick time.Duration `yaml:"tick"`
	// Workers is how many channels of each kind are delivered to concurrently. The kinds do
	// not wait for each other. Per channel, not per
	// message: a channel's messages are grouped into one request, and two requests to
	// the same chat room at once arrive in an order neither of them chose.
	Workers int `yaml:"workers"`

	// MaxAttempts is how many times one message is tried before it is given up on.
	// Finite on purpose. A message retried for ever against a dead endpoint keeps a
	// backlog growing that eventually hides the messages that could be delivered, and
	// the honest thing is to record the failure where an operator can see it.
	MaxAttempts int `yaml:"max_attempts"`
	// BaseBackoff is the first retry delay; each subsequent attempt doubles it up to
	// MaxBackoff.
	BaseBackoff time.Duration `yaml:"base_backoff"`
	MaxBackoff  time.Duration `yaml:"max_backoff"`

	HTTPTimeout time.Duration `yaml:"http_timeout"`
	SMTPTimeout time.Duration `yaml:"smtp_timeout"`

	// BaseURL is this product's own address, used to build the deep link in a message.
	// Empty means no link, which is a worse message but an honest one -- a link built
	// from a guessed hostname lands on nothing and teaches the reader not to click.
	BaseURL string `yaml:"base_url"`

	// AllowPrivateTargets permits notification endpoints on RFC 1918 and similar
	// addresses. See guard.go: it never permits loopback, link-local or cloud metadata,
	// which have no setting at all.
	AllowPrivateTargets bool `yaml:"allow_private_targets"`
	// AllowHosts names specific hostnames that may resolve anywhere, for the
	// deployment whose notification sink really is on this host.
	AllowHosts []string `yaml:"allow_hosts"`

	// ReconcileWindow bounds the sweeps that find what nobody was told about: firing
	// alerts, and alerts that ended where only their beginning was announced.
	// It is a window rather than "everything" so that enabling a channel does not
	// deliver the estate's entire alert history into it.
	ReconcileWindow time.Duration `yaml:"reconcile_window"`
	// StaleClaimAfter is when a claim by a dead worker is taken back. It has to exceed
	// the longest a delivery can legitimately take, or a slow endpoint has its work
	// stolen and delivered twice.
	StaleClaimAfter time.Duration `yaml:"stale_claim_after"`
}

// DefaultConfig is off, with timings chosen for a chat-room channel: a fifteen-second
// tick so a page is prompt, eight attempts over three quarters of an hour so a brief outage
// at the far end is survived without a backlog that outlives the incident.
func DefaultConfig() Config {
	return Config{
		Enabled:             false,
		Tick:                15 * time.Second,
		Workers:             4,
		MaxAttempts:         8,
		BaseBackoff:         30 * time.Second,
		MaxBackoff:          15 * time.Minute,
		HTTPTimeout:         15 * time.Second,
		SMTPTimeout:         20 * time.Second,
		AllowPrivateTargets: false,
		ReconcileWindow:     2 * time.Hour,
		StaleClaimAfter:     5 * time.Minute,
	}
}

// attempts is MaxAttempts, or what it is by default where it is not set.
func (c Config) attempts() int {
	if c.MaxAttempts <= 0 {
		return DefaultConfig().MaxAttempts
	}
	return c.MaxAttempts
}

// Guard builds the address guard this configuration describes.
func (c Config) Guard() Guard {
	return Guard{AllowPrivate: c.AllowPrivateTargets, AllowHosts: c.AllowHosts}
}

// backoffFor returns how long to wait before attempt n (1-based), doubling from
// BaseBackoff and capped at MaxBackoff.
func (c Config) backoffFor(attempt int) time.Duration {
	d := c.BaseBackoff
	if d <= 0 {
		d = 30 * time.Second
	}
	for i := 1; i < attempt && d < c.MaxBackoff; i++ {
		d *= 2
	}
	if c.MaxBackoff > 0 && d > c.MaxBackoff {
		d = c.MaxBackoff
	}
	return d
}
