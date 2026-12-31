package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/cluster"
)

func fingerprints(t *testing.T, edit func(*Config)) map[string]string {
	t.Helper()
	c := Default()
	if edit != nil {
		edit(&c)
	}
	out, err := c.Fingerprints()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Every group that is published is compared, and every one that is compared is published.
func TestFingerprintsAreTheOnesThatAreCompared(t *testing.T) {
	got := fingerprints(t, nil)
	got["drivers"] = "from the registry"
	for _, a := range cluster.Agreements {
		if got[a.Key] == "" {
			t.Errorf("%s is compared and not published", a.Key)
		}
		delete(got, a.Key)
	}
	for key := range got {
		t.Errorf("%s is published and not compared", key)
	}
}

func TestFingerprintsTellSettingsApart(t *testing.T) {
	ca := func(name, body string) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	same := fingerprints(t, nil)
	for want, edits := range map[string][]func(*Config){
		"retention": {
			func(c *Config) { c.Retention.RawDays = 30 },
			func(c *Config) { c.Retention.ComplianceRunDays = 1 },
			func(c *Config) { c.Flow.KeepPerHour = 7 },
		},
		"alerting": {
			func(c *Config) { c.Alerting.DependencySuppression = false },
			func(c *Config) { c.Alerting.CollectorScope.MinPercent = 5 },
		},
		"notify":     {func(c *Config) { c.Notify.AllowHosts = []string{"relay"} }},
		"messages":   {func(c *Config) { c.Notify.BaseURL = "https://nms" }, func(c *Config) { c.Cluster.AnnounceChannel = "ops" }},
		"backup":     {func(c *Config) { c.Backup.Interval = time.Hour }},
		"ssh":        {func(c *Config) { c.Backup.SSH.HostKeyPolicy = "strict" }},
		"compliance": {func(c *Config) { c.Compliance.MaxConfigAge = time.Hour }},
		"push":       {func(c *Config) { c.Push.FourEyes = true }},
		// Every server takes work back from one that is gone, whether or not it applies changes.
		"push_timeout": {func(c *Config) { c.Push.Timeout = time.Hour }},
		"sso":          {func(c *Config) { c.SSO.CAFile = ca("ca.pem", "A") }},
		"proxies":      {func(c *Config) { c.Server.TrustedProxies = []string{"10.0.0.5"} }},
		// What is right to differ, or says nothing about what comes out.
		"": {
			func(c *Config) { c.Listen, c.LogLevel, c.KeyFile = ":1", "debug", "elsewhere" },
			func(c *Config) { c.Poller.Workers, c.Notify.Workers, c.Alerting.Interval = 1, 1, time.Second },
			func(c *Config) { c.Syslog.Enabled, c.Trap.Communities = true, []string{"public"} },
			func(c *Config) { c.Retention.PartitionsAhead = 9 },
			func(c *Config) { c.Notify.AllowHosts = []string{} },
		},
	} {
		for i, edit := range edits {
			for key, print := range fingerprints(t, edit) {
				if (print != same[key]) != (key == want) {
					t.Errorf("%s, edit %d: %s changed: %v", want, i, key, print != same[key])
				}
			}
		}
	}
	a := fingerprints(t, func(c *Config) { c.SSO.CAFile, c.Notify.AllowHosts = ca("a.pem", "X\r\nY\r\n"), []string{"One", "two"} })
	b := fingerprints(t, func(c *Config) { c.SSO.CAFile, c.Notify.AllowHosts = ca("b.pem", "X\nY\n"), []string{"two", " one"} })
	if a["sso"] != b["sso"] || a["notify"] != b["notify"] {
		t.Error("the same thing written in another way counts as another setting")
	}
}

// A secret must not go in even as part of a hash, which can be tried until it fits.
func TestFingerprintsLeaveSecretsOut(t *testing.T) {
	got := fingerprints(t, func(c *Config) {
		c.SessionSecret, c.DatabaseURL, c.BootstrapPassword = "s3cret", "postgres://u:s3cret@db/x", "s3cret"
		c.Trap.Communities = []string{"s3cret"}
		c.Trap.V3Users = []TrapV3User{{Username: "u", AuthPass: "s3cret", PrivPass: "s3cret"}}
	})
	for key, print := range fingerprints(t, nil) {
		if got[key] != print {
			t.Errorf("%s depends on a secret", key)
		}
	}
	if b, _ := json.Marshal(got); strings.Contains(string(b), "s3cret") {
		t.Error("a secret is published")
	}
}
