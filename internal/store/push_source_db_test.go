package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// What a change was made from can be deleted while the change is kept, and the change still says
// what that was. While one could not be, no old configuration of any device was ever deleted.
func TestAChangeOutlivesWhatItWasMadeFrom(t *testing.T) {
	l := newFlowLab(t)
	ctx := context.Background()
	version := func(dev int64, n int) int64 {
		return l.id(`INSERT INTO config_versions (tenant_id, device_id, kind, version_no, content_hash, body_enc, redacted)
			VALUES ($1, $2, 'running', $3::int, md5($3::int::text), 'x', 'x') RETURNING id`, l.tenant, dev, n)
	}
	job := func(j NewPushJob) int64 {
		t.Helper()
		j.TenantID, j.Name = l.tenant, "a change"
		id, err := l.CreatePushJob(ctx, j)
		if err != nil {
			t.Fatal(err)
		}
		l.exec(`UPDATE config_push_jobs SET state = 'applied', finished_at = now() WHERE id = $1`, id)
		return id
	}
	keeps := func(id int64, name string) {
		t.Helper()
		j, err := l.GetPushJob(ctx, l.tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		if j.TemplateID != nil || j.SourceVersionID != nil || j.TemplateName+j.SourceLabel != name {
			t.Errorf("the change says %q", j.TemplateName+j.SourceLabel)
		}
	}
	a, b := l.device("a", "192.0.2.1"), l.device("b", "192.0.2.2")
	var ofA, ofB []int64
	for n := range 5 {
		ofA, ofB = append(ofA, version(a, n+1)), append(ofB, version(b, n+1))
	}

	tmpl := l.id(`INSERT INTO config_templates (tenant_id, name, body_enc, body_key_id, body) VALUES ($1, 't', 'x', 'k', 'x') RETURNING id`, l.tenant)
	used := job(NewPushJob{Kind: model.PushSnippet, TemplateID: &tmpl, TemplateName: "standard logging"})
	if gone, err := l.DeletePushTemplate(ctx, l.tenant, tmpl); err != nil || !gone {
		t.Fatalf("a template that was used cannot be deleted: %v", err)
	}
	keeps(used, "standard logging")

	restored := job(NewPushJob{Kind: model.PushRestore, SourceVersionID: &ofA[1], SourceLabel: "a v2"})
	if _, err := l.PruneConfigVersions(ctx, 2, 0); err != nil {
		t.Fatalf("no old configuration can be deleted: %v", err)
	}
	keeps(restored, "a v2")
	for i, dev := range []int64{a, b} {
		if n := l.id(`SELECT count(*) FROM config_versions WHERE device_id = $1`, dev); n != 3 { // the first, and the newest two
			t.Errorf("%d versions are left of device %d, want 3", n, i+1)
		}
	}

	last := job(NewPushJob{Kind: model.PushRestore, SourceVersionID: &ofB[4], SourceLabel: "b v5"})
	if err := l.DeleteDevice(ctx, l.tenant, b, LastWord{}); err != nil {
		t.Fatalf("a device that was restored from cannot be deleted: %v", err)
	}
	keeps(last, "b v5")

	// That there is something to send, and of the right kind, is still checked.
	for what, j := range map[string]NewPushJob{
		"a restore of nothing": {Kind: model.PushRestore},
		"a change of nothing":  {Kind: model.PushSnippet},
		"a restore with lines": {Kind: model.PushRestore, SourceVersionID: &ofA[4], BodyEnc: []byte("x")},
		"lines with a version": {Kind: model.PushSnippet, SourceVersionID: &ofA[4], BodyEnc: []byte("x")},
	} {
		j.TenantID, j.Name = l.tenant, "x"
		if _, err := l.CreatePushJob(ctx, j); err == nil {
			t.Errorf("%s is accepted", what)
		}
	}
}

// An installation that has been in use is upgraded: there are changes under way, results that
// were lost, and old rows that do not say what is recorded now.
func TestUpgradingAnInstallationWithChanges(t *testing.T) {
	base := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	name := fmt.Sprintf("upgrade_%d", time.Now().UnixNano())
	admin := func(sql string) error {
		c, err := pgx.Connect(ctx, base)
		if err != nil {
			return err
		}
		defer c.Close(ctx)
		_, err = c.Exec(ctx, sql)
		return err
	}
	if err := admin(`CREATE DATABASE ` + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`) })
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	st, err := Open(ctx, u.String(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	l := &flowLab{Store: st, t: t}

	// As far as the version before got.
	l.exec(`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`)
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if v := strings.TrimSuffix(e.Name(), ".sql"); v >= "0022" {
			l.exec(`INSERT INTO schema_migrations (version) VALUES ($1)`, v)
		}
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if n := l.id(`SELECT count(*) FROM information_schema.columns WHERE table_name = 'config_push_jobs' AND column_name = 'worked_on'`); n != 0 {
		t.Fatal("this does not start from the version before")
	}

	if l.tenant, err = st.DefaultTenantID(ctx); err != nil {
		t.Fatal(err)
	}
	var devs []int64
	for i := range 6 {
		devs = append(devs, l.device(fmt.Sprintf("d%d", i+1), fmt.Sprintf("192.0.2.%d", i+1)))
	}
	job := func(name, state, risk, more string) int64 {
		return l.id(`INSERT INTO config_push_jobs (tenant_id, name, kind, body_enc, state, risk, approved_by, approved_at, finished_at, redact_rev)
			VALUES ($1, $2, 'snippet', 'x', $3, $4, 'root', now() - interval '2 hours', `+more+`, $5) RETURNING id`, l.tenant, name, state, risk, model.RedactRev)
	}
	task := func(job int64, seq int, dev any, state, risk, started, finished string) int64 {
		return l.id(`INSERT INTO config_push_tasks (tenant_id, job_id, device_id, seq, hostname, state, plan, started_at, finished_at, redact_rev, reason)
			VALUES ($1, $2, $3, $4, 'd', $5, jsonb_build_object('risk', $6::text), now() - $7::interval, now() - $8::interval, $9, 'as it was') RETURNING id`,
			l.tenant, job, dev, seq, state, risk, started, finished, model.RedactRev)
	}
	const none = "NULL"
	under := job("under way", "applying", "safe", none)
	task(under, 1, devs[0], "applied", "safe", "30 minutes", "20 minutes")
	kept := task(under, 2, devs[1], "applying", "safe", "5 minutes", "0 minutes")
	task(under, 3, devs[2], "planned", "safe", "0 minutes", "0 minutes")
	twice := job("under way too", "applying", "safe", none)
	older := task(twice, 1, devs[1], "applying", "safe", "15 minutes", "0 minutes")
	alone := task(twice, 2, devs[3], "applying", "safe", "15 minutes", "0 minutes")
	noDevice := []int64{task(twice, 3, nil, "applying", "safe", "15 minutes", "0 minutes"), task(twice, 4, nil, "applying", "safe", "15 minutes", "0 minutes")}
	over := job("over", "partial", "safe", "now()")
	lost := task(over, 1, devs[1], "applying", "safe", "1 minute", "0 minutes") // newer than the one that is under way
	l.exec(`UPDATE config_push_tasks SET confirm_armed_at = now() WHERE id = $1`, lost)
	stuck := job("one was refused", "planned", "refused", none)
	task(stuck, 1, devs[4], "blocked", "refused", "0 minutes", "0 minutes")
	task(stuck, 2, devs[5], "planned", "sensitive", "0 minutes", "0 minutes")
	task(stuck, 3, devs[0], "no_change", "safe", "0 minutes", "0 minutes")
	refused := job("all were refused", "failed", "refused", "now()")
	task(refused, 1, devs[4], "blocked", "refused", "0 minutes", "0 minutes")

	l.exec(`DELETE FROM schema_migrations WHERE version >= '0022'`)
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("the upgrade fails: %v", err)
	}

	states := func(ids ...int64) string {
		var out []string
		for _, id := range ids {
			tk, err := st.GetPushTask(ctx, l.tenant, id)
			if err != nil {
				t.Fatal(err)
			}
			s := string(tk.State)
			if tk.Withheld {
				s += " withheld"
			}
			if strings.Contains(tk.Reason, "Look at the device") != (tk.State == model.PushTaskUnverified) {
				t.Errorf("a device that is %s says %q", tk.State, tk.Reason)
			}
			out = append(out, s)
		}
		return strings.Join(out, ", ")
	}
	if got := states(kept, alone, noDevice[0], noDevice[1]); got != "applying, applying, applying, applying" {
		t.Errorf("devices that are being changed: %s", got)
	}
	if got := states(older, lost); got != "unverified, unverified" {
		t.Errorf("devices that nobody is changing any more: %s", got)
	}
	if list, err := st.ArmedPushTasks(ctx, 0); err != nil || len(list) != 0 {
		t.Errorf("%d timers run, %v", len(list), err)
	}
	for id, want := range map[int64]string{
		under:   "applying safe 3 1 0 0",
		twice:   "applying safe 4 1 0 0",
		over:    "partial safe 1 1 0 0",
		stuck:   "planned sensitive 3 0 1 1",
		refused: "failed refused 1 0 0 1",
	} {
		j, err := st.GetPushJob(ctx, l.tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(j.State, " ", j.Risk, " ", j.DevicesTotal, j.DevicesChanged, j.DevicesNoChange, j.DevicesBlocked); got != want {
			t.Errorf("%s: %s, want %s", j.Name, got, want)
		}
	}

	// The change under way goes on, although it was approved two hours ago: a device was finished
	// twenty minutes ago.
	l.exec(`UPDATE config_push_tasks SET state = 'planned' WHERE id = $1`, kept)
	jobs, err := st.ClaimPushJobs(ctx, 9, "a/1", time.Hour)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("%d are taken up, %v", len(jobs), err)
	}
	if err := st.StartPushTask(ctx, kept, "a/1", time.Hour); err != nil {
		t.Errorf("it does not go on: %v", err)
	}
	// And a template that was used before the upgrade can be deleted after it.
	tmpl := l.id(`INSERT INTO config_templates (tenant_id, name, body_enc, body_key_id, body) VALUES ($1, 't', 'x', 'k', 'x') RETURNING id`, l.tenant)
	l.exec(`UPDATE config_push_jobs SET body_enc = NULL, template_id = $2 WHERE id = $1`, over, tmpl)
	if _, err := st.DeletePushTemplate(ctx, l.tenant, tmpl); err != nil {
		t.Error(err)
	}
}

// PostgreSQL looks for what refers to a row that is deleted, and reads the whole table for each
// row if there is no index. Configurations are deleted by the thousand.
func TestWhatRefersToAConfigurationIsIndexed(t *testing.T) {
	l := newFlowLab(t)
	rows, err := l.pool.Query(context.Background(), `
		SELECT c.conrelid::regclass::text || '.' || a.attname
		  FROM pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
		 WHERE c.contype = 'f' AND c.confrelid = 'config_versions'::regclass
		   AND NOT EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.conrelid AND i.indkey[0] = c.conkey[1])`)
	if err != nil {
		t.Fatal(err)
	}
	without, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, column := range without {
		t.Errorf("%s has no index", column)
	}
}

// The database does not ask for it, because the record of a change outlives its source.
func TestAChangeIsNotAskedForWithoutASource(t *testing.T) {
	for _, kind := range []model.PushKind{model.PushRestore, model.PushSnippet} {
		var refused Refusal
		_, err := (&Store{}).CreatePushJob(context.Background(), NewPushJob{TenantID: 1, Name: "n", Kind: kind})
		if !errors.As(err, &refused) {
			t.Errorf("a %s without a source: %v", kind, err)
		}
	}
}
