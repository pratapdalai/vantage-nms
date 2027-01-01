package config

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// TestEveryKeyOfTheExampleHasAVariable: the example file says so in its first lines, and
// somebody who runs this in a container has nothing else to go by. The variable has to do
// something, too, so each is set to a value that is not the default.
func TestEveryKeyOfTheExampleHasAVariable(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "deploy", "vantage.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var file map[string]any
	if err := yaml.Unmarshal(body, &file); err != nil {
		t.Fatal(err)
	}
	var keys []string
	var walk func(prefix string, m map[string]any)
	walk = func(prefix string, m map[string]any) {
		for name, v := range m {
			if below, ok := v.(map[string]any); ok {
				walk(prefix+name+".", below)
				continue
			}
			keys = append(keys, prefix+name)
		}
	}
	walk("", file)
	if len(keys) < 100 {
		t.Fatalf("only %d keys found in the example; this test no longer sees them", len(keys))
	}

	for _, key := range keys {
		cfg := Default()
		var at reflect.Value
		for _, s := range settings(&cfg) {
			if s.key == key {
				at = s.value
			}
		}
		if !at.IsValid() {
			t.Errorf("%s is in the example and is not a setting", key)
			continue
		}
		before := at.Interface()
		text := "something-else"
		var want any = text
		switch v := before.(type) {
		case bool:
			want, text = !v, map[bool]string{true: "true", false: "false"}[!v]
		case int:
			want, text = 4321, "4321"
		case float64:
			want, text = 43.25, "43.25"
		case time.Duration:
			want, text = 4321*time.Second, "4321s"
		case []string:
			want, text = []string{"one", "two"}, "one, two"
		}
		warnings, err := fromEnvironment(&cfg, []string{envName(key) + "=" + text})
		if err != nil || len(warnings) > 0 {
			t.Errorf("%s: %v %v", envName(key), err, warnings)
		}
		if got := at.Interface(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s=%s left %s at %v", envName(key), text, key, got)
		}
	}
}

// TestNoTwoKeysShareAVariable: a.b_c and a_b.c would.
func TestNoTwoKeysShareAVariable(t *testing.T) {
	cfg := Default()
	seen := map[string]string{}
	for _, s := range settings(&cfg) {
		name := envName(s.key)
		if other, ok := seen[name]; ok {
			t.Errorf("%s stands for %s and for %s", name, other, s.key)
		}
		if key, ok := shortNames[name]; ok {
			t.Errorf("%s is the regular name of %s and the short one of %s", name, s.key, key)
		}
		seen[name] = s.key
	}
	for name, key := range shortNames {
		if _, ok := seen[envName(key)]; !ok {
			t.Errorf("%s stands for %s, which is not a setting", name, key)
		}
	}
}

// TestTheVariablesFromBeforeStillWork lists the names that were in use when they were
// still written out one by one. Existing installations set them.
func TestTheVariablesFromBeforeStillWork(t *testing.T) {
	names := strings.Fields(`
		VANTAGE_LISTEN VANTAGE_DATABASE_URL VANTAGE_LOG_LEVEL VANTAGE_LOG_FORMAT VANTAGE_KEY_FILE
		VANTAGE_SESSION_SECRET VANTAGE_WEB_ROOT VANTAGE_NEW_KEY VANTAGE_SERVER_TRUSTED_PROXIES
		VANTAGE_CLUSTER_NODE_NAME VANTAGE_CLUSTER_HEARTBEAT VANTAGE_CLUSTER_DEAD_AFTER
		VANTAGE_CLUSTER_SHUTDOWN_DELAY VANTAGE_CLUSTER_ANNOUNCE_CHANNEL VANTAGE_BOOTSTRAP_EMAIL
		VANTAGE_BOOTSTRAP_PASSWORD VANTAGE_SSO_ALLOW_HOSTS VANTAGE_SSO_CA_FILE
		VANTAGE_POLLER_WORKERS VANTAGE_POLLER_ENABLED VANTAGE_POLLER_INTERVAL
		VANTAGE_POLLER_TIMEOUT VANTAGE_DISCOVERY_WORKERS VANTAGE_DISCOVERY_ENABLED
		VANTAGE_DISCOVERY_ALLOW_LOOPBACK VANTAGE_ALERTING_INTERVAL VANTAGE_ALERTING_ENABLED
		VANTAGE_DEPENDENCY_SUPPRESSION VANTAGE_COLLECTOR_SCOPE
		VANTAGE_COLLECTOR_SCOPE_MIN_UNEXPLAINED VANTAGE_COLLECTOR_SCOPE_MIN_DEVICES
		VANTAGE_COLLECTOR_SCOPE_MIN_PERCENT VANTAGE_RETENTION_RAW_DAYS
		VANTAGE_RETENTION_EVENT_DAYS VANTAGE_RETENTION_FLOW_DAYS VANTAGE_RETENTION_FLOW_HOUR_DAYS
		VANTAGE_RETENTION_CONFIG_VERSIONS VANTAGE_RETENTION_CONFIG_DAYS VANTAGE_BACKUP_ENABLED
		VANTAGE_BACKUP_INTERVAL VANTAGE_BACKUP_WORKERS VANTAGE_BACKUP_SSH_PORT
		VANTAGE_BACKUP_HOST_KEY_POLICY VANTAGE_BACKUP_LEGACY_SSH
		VANTAGE_BACKUP_FOLLOW_CHANGE_EVENTS VANTAGE_NOTIFY_ENABLED VANTAGE_NOTIFY_TICK
		VANTAGE_NOTIFY_WORKERS VANTAGE_NOTIFY_MAX_ATTEMPTS VANTAGE_NOTIFY_BASE_URL
		VANTAGE_NOTIFY_ALLOW_PRIVATE_TARGETS VANTAGE_NOTIFY_ALLOW_HOSTS VANTAGE_PUSH_ENABLED
		VANTAGE_PUSH_FOUR_EYES VANTAGE_PUSH_MAX_DEVICES VANTAGE_PUSH_TIMEOUT
		VANTAGE_PUSH_ANNOUNCE_CHANNEL VANTAGE_COMPLIANCE_ENABLED VANTAGE_COMPLIANCE_SWEEP_INTERVAL
		VANTAGE_COMPLIANCE_POLL_INTERVAL VANTAGE_COMPLIANCE_WORKERS
		VANTAGE_COMPLIANCE_MAX_CONFIG_AGE VANTAGE_REPORTING_ENABLED VANTAGE_REPORTING_TICK
		VANTAGE_REPORTING_TIMEOUT VANTAGE_REPORTING_MAX_ROWS VANTAGE_REPORTING_SLA_TICK
		VANTAGE_SYSLOG_ENABLED VANTAGE_SYSLOG_LISTEN VANTAGE_SYSLOG_LISTEN_TCP
		VANTAGE_SYSLOG_READ_BUFFER VANTAGE_TRAP_ENABLED VANTAGE_TRAP_LISTEN
		VANTAGE_TRAP_ACCEPT_ANY_COMMUNITY VANTAGE_TRAP_COMMUNITIES VANTAGE_INGEST_QUEUE_SIZE
		VANTAGE_INGEST_PER_SOURCE_RATE VANTAGE_INGEST_PER_SOURCE_BURST VANTAGE_FLOW_ENABLED
		VANTAGE_FLOW_LISTEN VANTAGE_FLOW_READ_BUFFER VANTAGE_FLOW_QUEUE_SIZE
		VANTAGE_FLOW_PER_SOURCE_RATE VANTAGE_FLOW_PER_SOURCE_BURST VANTAGE_FLOW_FLUSH_INTERVAL
		VANTAGE_FLOW_SENDERS_INTERVAL VANTAGE_FLOW_MAX_CONVERSATIONS VANTAGE_FLOW_KEEP_PER_FLUSH
		VANTAGE_FLOW_KEEP_PER_HOUR`)
	cfg := Default()
	known := map[string]bool{}
	for _, s := range settings(&cfg) {
		known[envName(s.key)] = true
	}
	for _, name := range names {
		if !known[name] && shortNames[name] == "" {
			t.Errorf("%s no longer does anything", name)
		}
	}
}

func TestTheShortNamesReachTheirSettings(t *testing.T) {
	cfg := Default()
	warnings, err := fromEnvironment(&cfg, []string{
		"VANTAGE_DEPENDENCY_SUPPRESSION=false",
		"VANTAGE_COLLECTOR_SCOPE=false",
		"VANTAGE_COLLECTOR_SCOPE_MIN_PERCENT=77",
		"VANTAGE_BACKUP_HOST_KEY_POLICY=strict",
		"VANTAGE_BACKUP_LEGACY_SSH=true",
		"VANTAGE_FLOW_READ_BUFFER=1234",
		// Both names of one setting: the one that follows the rule counts.
		"VANTAGE_SYSLOG_READ_BUFFER_BYTES=2222",
		"VANTAGE_SYSLOG_READ_BUFFER=1111",
	})
	if err != nil || len(warnings) > 0 {
		t.Fatal(err, warnings)
	}
	if cfg.Alerting.DependencySuppression || cfg.Alerting.CollectorScope.Enabled ||
		cfg.Alerting.CollectorScope.MinPercent != 77 ||
		cfg.Backup.SSH.HostKeyPolicy != "strict" || !cfg.Backup.SSH.LegacyAlgorithms ||
		cfg.Flow.ReadBufferBytes != 1234 || cfg.Syslog.ReadBufferBytes != 2222 {
		t.Errorf("not all of them arrived: %+v %+v %+v %+v",
			cfg.Alerting, cfg.Backup.SSH, cfg.Flow, cfg.Syslog)
	}
}

// TestAValueThatCannotBeReadIsRefused, and says what would have been right, but not what
// was there: that can be a password in the wrong variable.
func TestAValueThatCannotBeReadIsRefused(t *testing.T) {
	for _, tc := range []struct{ entry, wants string }{
		{"VANTAGE_PUSH_FOUR_EYES=ture", "true or false"},
		{"VANTAGE_POLLER_WORKERS=many", "a whole number"},
		{"VANTAGE_INGEST_PER_SOURCE_RATE=fast", "a number"},
		{"VANTAGE_POLLER_INTERVAL=15", "a duration"},
	} {
		name, value, _ := strings.Cut(tc.entry, "=")
		t.Setenv("VANTAGE_DATABASE_URL", "postgres://localhost/test")
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			_, err := Load("")
			if err == nil {
				t.Fatal("the server starts, and the setting is not what somebody asked for")
			}
			if !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), tc.wants) {
				t.Errorf("the message does not say what is wrong: %v", err)
			}
			if value != "15" && strings.Contains(err.Error(), value) {
				t.Errorf("the message repeats the value: %v", err)
			}
		})
	}
}

func TestTheWordsForYesAndNo(t *testing.T) {
	for text, want := range map[string]bool{
		"yes": true, "On": true, "1": true, "TRUE": true, " true ": true,
		"no": false, "off": false, "0": false, "False": false,
	} {
		cfg := Default()
		cfg.Push.FourEyes = !want
		if _, err := fromEnvironment(&cfg, []string{"VANTAGE_PUSH_FOUR_EYES=" + text}); err != nil {
			t.Errorf("%q: %v", text, err)
		}
		if cfg.Push.FourEyes != want {
			t.Errorf("%q was read as %v", text, !want)
		}
	}
}

// TestAnEmptyVariableIsNotAZero: a compose file with ${SOMETHING:-} passes on an empty one.
func TestAnEmptyVariableIsNotAZero(t *testing.T) {
	cfg := Default()
	cfg.Backup.SSH.HostKeyPolicy = "strict"
	cfg.WebRoot = "somewhere"
	if _, err := fromEnvironment(&cfg, []string{"VANTAGE_BACKUP_SSH_HOST_KEY_POLICY=", "VANTAGE_WEB_ROOT="}); err != nil {
		t.Fatal(err)
	}
	if cfg.Backup.SSH.HostKeyPolicy != "strict" || cfg.WebRoot != "" {
		t.Errorf("the policy is %q, and the directory %q", cfg.Backup.SSH.HostKeyPolicy, cfg.WebRoot)
	}

	cfg = Default()
	if _, err := fromEnvironment(&cfg, []string{
		"VANTAGE_POLLER_WORKERS=", "VANTAGE_POLLER_INTERVAL=", "VANTAGE_POLLER_ENABLED=",
		"VANTAGE_INGEST_PER_SOURCE_RATE= "}); err != nil {
		t.Fatal(err)
	}
	if want := Default(); !reflect.DeepEqual(cfg, want) {
		t.Errorf("empty variables changed the settings: %+v", cfg.Poller)
	}
}

// TestWhatDoesNothingIsSaid: a mistyped variable, and one for a setting that only the file
// can hold. What Kubernetes adds by itself, and what the tests use, is not worth a word.
func TestWhatDoesNothingIsSaid(t *testing.T) {
	cfg := Default()
	warnings, err := fromEnvironment(&cfg, []string{
		"=C:=C:\\somewhere",
		"PATH=/bin",
		"VANTAGE_POLER_WORKERS=hunter2",
		"VANTAGE_TRAP_V3_USERS=hunter2",
		"VANTAGE_SSH_PORT=2222",
		"VANTAGE_SERVICE_HOST=10.0.0.1",
		"VANTAGE_SERVICE_PORT_HTTP=8080",
		"VANTAGE_PORT=tcp://10.0.0.1:8080",
		"VANTAGE_PORT_8080_TCP_ADDR=10.0.0.1",
		"VANTAGE_TEST_DATABASE_URL=postgres://localhost/test",
		"VANTAGE_BACKUP_SSH_PORT=2022",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 3 || !slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, "VANTAGE_SSH_PORT") }) ||
		!slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, "VANTAGE_POLER_WORKERS") }) ||
		!slices.ContainsFunc(warnings, func(w string) bool {
			return strings.Contains(w, "VANTAGE_TRAP_V3_USERS") && strings.Contains(w, "configuration file")
		}) {
		t.Errorf("warnings: %q", warnings)
	}
	if strings.Contains(strings.Join(warnings, " "), "hunter2") {
		t.Errorf("a warning repeats the value: %q", warnings)
	}
	if cfg.Backup.SSH.Port != 2022 {
		t.Error("a setting that ends like a variable of Kubernetes was passed over")
	}
}

func load(t *testing.T, body string) (Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vantage.yaml")
	if err := os.WriteFile(path, []byte("database_url: postgres://localhost/test\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

// TestAFileThatIsNotThereIsRefused: the defaults would delete what the file says to keep.
func TestAFileThatIsNotThereIsRefused(t *testing.T) {
	t.Setenv("VANTAGE_DATABASE_URL", "postgres://localhost/test")
	if _, err := Load(filepath.Join(t.TempDir(), "vantage.yml")); err == nil || !strings.Contains(err.Error(), "vantage.yml") {
		t.Errorf("got %v", err)
	}
}

// TestAWrongFileDoesNotGiveItsSecretsAway: the message goes to the log.
func TestAWrongFileDoesNotGiveItsSecretsAway(t *testing.T) {
	for _, value := range []string{"s3cr3tRO", "a-much-longer-one", "'with`one'"} {
		_, err := load(t, "trap:\n  communities: "+value+"\n")
		if err == nil || !strings.Contains(err.Error(), "line 3") || !strings.Contains(err.Error(), "[]string") {
			t.Fatalf("the message does not say what is wrong: %v", err)
		}
		if strings.Contains(err.Error(), "s3c") || strings.Contains(err.Error(), "a-m") || strings.Contains(err.Error(), "with") {
			t.Errorf("the message repeats the value: %v", err)
		}
	}
}

// TestNothingIsNoInterval: a ticker of zero ends the process, and a batch of zero polls no
// device without a word.
func TestNothingIsNoInterval(t *testing.T) {
	for _, c := range []struct{ block, setting string }{
		{"poller", "interval: 0s"}, {"poller", "timeout: 0s"}, {"poller", "batch_size: 0"}, {"poller", "interval: -5s"},
		{"alerting", "interval: 0s"}, {"alerting", "data_window: 0s"}, {"notify", "tick: 0s"},
	} {
		key, _, _ := strings.Cut(c.setting, ":")
		if _, err := load(t, c.block+":\n  enabled: true\n  "+c.setting+"\n"); err == nil || !strings.Contains(err.Error(), c.block+"."+key) {
			t.Errorf("%s, %s: %v", c.block, c.setting, err)
		}
		if _, err := load(t, c.block+":\n  enabled: false\n  "+c.setting+"\n"); err != nil {
			t.Errorf("%s is off, and %s keeps the server from starting: %v", c.block, c.setting, err)
		}
	}
}

// TestAMistypedKeyInTheFileIsSaid: without this the file loads, the key does nothing, and
// the default is in force.
func TestAMistypedKeyInTheFileIsSaid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vantage.yaml")
	if err := os.WriteFile(path, []byte("database_url: postgres://localhost/test\n"+
		"push:\n  four_eye: hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("a file from another version, with one key more, must still load: %v", err)
	}
	if len(cfg.Warnings) != 1 || !strings.Contains(cfg.Warnings[0], "four_eye") ||
		!strings.Contains(cfg.Warnings[0], "line 3") || strings.Contains(cfg.Warnings[0], "hunter2") {
		t.Errorf("warnings: %q", cfg.Warnings)
	}

	cfg, err = Load(filepath.Join("..", "..", "deploy", "vantage.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Warnings) != 0 {
		t.Errorf("the example that we ship has keys that do nothing: %q", cfg.Warnings)
	}
}
