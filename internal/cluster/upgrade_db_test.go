package cluster

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/store"
)

// A server from before servers knew of each other claims a change once and never again. While it
// is finishing devices it is alive, and a change taken from it is typed into them twice.
func TestAChangeIsNotTakenFromAnOlderServerAtWork(t *testing.T) {
	l := newLab(t)
	job := one[int64](l, `INSERT INTO config_push_jobs (tenant_id, name, kind, body_enc, body_key_id, state, claimed_by, claimed_at, started_at)
		VALUES ($1, 'long', 'snippet', 'x', 'k', 'applying', 'old-host/77', now() - interval '3 hours', now() - interval '3 hours') RETURNING id`, l.tenant)
	dev := one[int64](l, `INSERT INTO devices (tenant_id, hostname, mgmt_ip) VALUES ($1, 'sw', '10.0.0.1') RETURNING id`, l.tenant)
	l.exec(`INSERT INTO config_push_tasks (job_id, tenant_id, device_id, hostname, platform, seq, state, started_at)
		VALUES ($1, $2, $3, 'sw', 'x', 1, 'applying', now() - interval '5 minutes')`, job, l.tenant, dev)
	o := store.RecoverOptions{Push: 10 * time.Minute, Notify: time.Minute, Backup: time.Hour, Report: time.Hour}
	held := func() bool {
		if _, err := l.Recover(l.ctx, o); err != nil {
			t.Fatal(err)
		}
		return one[bool](l, `SELECT claimed_by IS NOT NULL FROM config_push_jobs WHERE id = $1`, job)
	}
	if !held() {
		t.Fatal("a change was taken from a server that began a device five minutes ago")
	}
	l.exec(`UPDATE config_push_tasks SET state = 'applied', finished_at = now() - interval '29 minutes', started_at = now() - interval '35 minutes'`)
	if !held() {
		t.Error("a change was taken from a server that finished a device less than three times the limit ago")
	}
	l.exec(`UPDATE config_push_tasks SET finished_at = now() - interval '31 minutes'`)
	if held() {
		t.Error("a change that nobody has worked on for long is never taken up")
	}
}

func TestAnOlderServerIsNoticed(t *testing.T) {
	l := newLab(t)
	l.open() // another server of this version, which is not to be taken for one
	older := func() []string {
		got, err := l.OlderServers(l.ctx)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := older(); len(got) != 0 {
		t.Fatalf("servers of this version are taken for older ones: %v", got)
	}
	cfg, err := pgx.ParseConfig(l.dsn)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(l.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(l.ctx)
	ask := func(sql string) {
		if _, err := conn.Exec(l.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	ask(`SELECT count(*) FROM devices`)
	if got := older(); len(got) != 0 {
		t.Errorf("a program that only reads is taken for a server: %v", got)
	}
	ask(`UPDATE devices SET last_polled = now() WHERE FALSE`)
	if got := older(); len(got) != 1 {
		t.Fatalf("an older server at work is not noticed: %v", got)
	}
	ask(`SELECT 1`)
	if got := older(); len(got) != 1 {
		t.Errorf("it is forgotten as soon as it asks something else: %v", got)
	}
	_ = conn.Close(l.ctx)
	eventually(t, 10*time.Second, "the older server is gone", func() bool { return len(older()) == 0 })
}

// The key was lost under a version that did not record it. The one that is here has sealed
// something since, so it is the one in use, and the key that secrets are masked with is not.
func TestAKeyThatWasLostBeforeKeysWereRecorded(t *testing.T) {
	l := newLab(t)
	dir := t.TempDir()
	var logged bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logged, nil))
	unlock := func(file string, newKey bool) Secrets {
		s, err := Unlock(l.ctx, l.Store, filepath.Join(dir, file), "", newKey, log)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	l.exec(`DELETE FROM config_redaction_keys`)
	lost := unlock("lost", false)
	if _, err := l.RedactionKey(l.ctx, l.tenant, lost.Vault); err != nil {
		t.Fatal(err)
	}
	l.exec(`DELETE FROM cluster_secrets`)
	if err := os.WriteFile(filepath.Join(dir, "now"), []byte(strings.Repeat("cd", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	now := unlock("now", true)
	// As the older version left it: a credential entered again, the masking key as it was.
	l.exec(`DELETE FROM cluster_secrets`)
	l.exec(`DELETE FROM config_redaction_keys`)
	if _, err := l.RedactionKey(l.ctx, l.tenant, lost.Vault); err != nil {
		t.Fatal(err)
	}
	l.exec(`INSERT INTO credentials (tenant_id, name, kind, secret_enc, key_id) VALUES ($1, 'c', 'snmp_v2c', '\x00', $2)`, l.tenant, now.KeyID)

	for range 2 {
		logged.Reset()
		unlock("now", false)
		if !strings.Contains(logged.String(), "VANTAGE_NEW_KEY") {
			t.Errorf("a start does not say what to do: %s", &logged)
		}
	}
	if _, err := l.RedactionKey(l.ctx, l.tenant, now.Vault); err == nil || !strings.Contains(err.Error(), "VANTAGE_NEW_KEY") {
		t.Errorf("a backup that fails does not say what to do: %v", err)
	}
	unlock("now", true)
	if _, err := l.RedactionKey(l.ctx, l.tenant, now.Vault); err != nil {
		t.Errorf("a new key was asked for, and secrets still cannot be masked: %v", err)
	}
	logged.Reset()
	unlock("now", false)
	if logged.Len() > 0 {
		t.Errorf("there is nothing left to say: %s", &logged)
	}
}

// Whoever took the key file may have taken the one beside it, so what sessions were signed
// with is not carried over to a new key.
func TestANewKeyDoesNotKeepTheOldSessions(t *testing.T) {
	l := newLab(t)
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	const legacy = "a-secret-from-before-that-is-long-enough"
	if err := os.WriteFile(key+".session", []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	l.exec(`DELETE FROM config_redaction_keys`)
	l.exec(`INSERT INTO credentials (tenant_id, name, kind, secret_enc, key_id) VALUES ($1, 'c', 'snmp_v2c', '\x00', 'local:gone')`, l.tenant)
	s, err := Unlock(l.ctx, l.Store, key, "", true, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if s.Session == legacy || len(s.Session) < 32 {
		t.Error("sessions from before the key was lost are still accepted")
	}
}
