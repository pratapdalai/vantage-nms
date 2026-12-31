package topology

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// lab is a database for one test, and servers that share it.
type lab struct {
	t      *testing.T
	ctx    context.Context
	dsn    string
	reg    *drivers.Registry
	st     *store.Store
	tenant int64
}

func newLab(t *testing.T) *lab {
	t.Helper()
	base := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	name := fmt.Sprintf("topology_%d", time.Now().UnixNano())
	admin := func(sql string) error {
		c, err := pgx.Connect(context.Background(), base)
		if err != nil {
			return err
		}
		defer c.Close(context.Background())
		_, err = c.Exec(context.Background(), sql)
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
	l := &lab{t: t, ctx: ctx, dsn: u.String()}
	if l.reg, err = drivers.Load(""); err != nil {
		t.Fatal(err)
	}
	l.st = l.open("")
	if err := l.st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if l.tenant, err = l.st.DefaultTenantID(ctx); err != nil {
		t.Fatal(err)
	}
	return l
}

// open is another server's store, which its connections can be told apart by.
func (l *lab) open(application string) *store.Store {
	l.t.Helper()
	u, _ := url.Parse(l.dsn)
	q := u.Query()
	if application != "" {
		q.Set("application_name", application)
	}
	u.RawQuery = q.Encode()
	st, err := store.Open(l.ctx, u.String(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(st.Close)
	return st
}

func (l *lab) builder(st *store.Store) *Builder {
	return New(st, l.reg, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func (l *lab) exec(sql string, args ...any) {
	l.t.Helper()
	if _, err := l.st.Pool().Exec(l.ctx, sql, args...); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
}

func (l *lab) count(sql string, args ...any) (n int) {
	l.t.Helper()
	if err := l.st.Pool().QueryRow(l.ctx, sql, args...).Scan(&n); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
	return n
}

// until waits for something without a guess about how long it takes.
func (l *lab) until(what string, ok func() bool) {
	l.t.Helper()
	for !ok() {
		if l.ctx.Err() != nil {
			l.t.Fatalf("%s did not happen", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waiting counts the sessions that wait for an advisory lock.
func (l *lab) waiting() int {
	return l.count(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`)
}

func (l *lab) device(name, addr string) {
	l.t.Helper()
	l.exec(`INSERT INTO devices (tenant_id, hostname, sys_name, mgmt_ip) VALUES ($1, $2, $2, $3)`, l.tenant, name, addr)
}

// Two servers finish a discovery at the same time. The one that read the inventory first is
// the last to write, and what the other one had found in between must survive that.
func TestTwoServersRebuildAtOnce(t *testing.T) {
	l := newLab(t)
	l.device("core", "10.0.0.1")
	// The slow server stops just before it replaces the tree, for as long as the test holds
	// this lock.
	l.exec(`CREATE FUNCTION hold_the_slow_one() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF current_setting('application_name') LIKE 'slow%' THEN PERFORM pg_advisory_xact_lock(4711); END IF;
			RETURN NULL;
		END $$`)
	l.exec(`CREATE TRIGGER hold BEFORE DELETE ON device_dependencies FOR EACH STATEMENT EXECUTE FUNCTION hold_the_slow_one()`)
	gate, err := pgx.Connect(l.ctx, l.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close(context.Background())
	if _, err := gate.Exec(l.ctx, `SELECT pg_advisory_lock(4711)`); err != nil {
		t.Fatal(err)
	}

	slow, quick := l.builder(l.open("slow")), l.builder(l.open("quick"))
	errs := make(chan error, 2)
	go func() { _, _, err := slow.Rebuild(l.ctx, l.tenant); errs <- err }()
	l.until("the slow server reaching its last step", func() bool { return l.waiting() == 1 })

	l.device("access", "10.0.0.2")
	l.exec(`INSERT INTO neighbors (tenant_id, device_id, local_ifindex, source, remote_sys_name)
		SELECT tenant_id, id, 1, 'lldp', 'core' FROM devices WHERE hostname = 'access'`)
	go func() { _, _, err := quick.Rebuild(l.ctx, l.tenant); errs <- err }()
	// Either it waits its turn, or it is through, which is the mistake.
	l.until("the quick server getting as far as it can", func() bool { return l.waiting() == 2 || len(errs) == 1 })

	if _, err := gate.Exec(l.ctx, `SELECT pg_advisory_unlock(4711)`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if n := l.count(`SELECT count(*) FROM device_dependencies`); n != 2 {
		t.Errorf("%d devices are in the tree, want both", n)
	}
	if n := l.count(`SELECT count(*) FROM device_dependencies dd JOIN devices d ON d.id = dd.device_id
		WHERE dd.parent_device_id IS NOT NULL OR dd.downstream_count > 0`); n != 2 {
		t.Error("the devices are not behind one another in the tree")
	}
}

// More rebuilds are asked for on one server than it has connections to the database.
func TestManyRebuildsDoNotUseUpTheConnections(t *testing.T) {
	l := newLab(t)
	l.device("core", "10.0.0.1")
	st := l.open("")
	b := l.builder(st)
	n := int(st.Pool().Config().MaxConns) + 8

	// All of them are waiting before the first one may begin.
	ctx, cancel := context.WithTimeout(l.ctx, time.Minute)
	defer cancel()
	release, held := make(chan struct{}), make(chan struct{})
	other := l.open("")
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := other.WithTopologyLock(ctx, l.tenant, func(*store.TopologyLock) error {
			close(held)
			<-release
			return nil
		}); err != nil {
			t.Error(err)
		}
	})
	select {
	case <-held:
	case <-ctx.Done():
		t.Fatal("no lock")
	}
	errs := make(chan error, n)
	var started sync.WaitGroup
	for range n {
		started.Add(1)
		go func() { started.Done(); _, _, err := b.Rebuild(ctx, l.tenant); errs <- err }()
	}
	started.Wait()
	l.until("the first rebuild waiting", func() bool { return l.waiting() > 0 })
	// Time for the rest to do the wrong thing. That it is too short on a slow computer can
	// only hide the mistake there, and not make a mistake of what is right.
	time.Sleep(500 * time.Millisecond)
	close(release)
	wg.Wait()
	for range n {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// Whoever gives up waiting leaves nothing locked.
func TestGivingUpOnARebuild(t *testing.T) {
	l := newLab(t)
	l.device("core", "10.0.0.1")
	st, other := l.open(""), l.open("")
	b := l.builder(st)
	if err := other.WithTopologyLock(l.ctx, l.tenant, func(*store.TopologyLock) error {
		ctx, cancel := context.WithCancel(l.ctx)
		errs := make(chan error, 2)
		for range 2 {
			go func() { _, _, err := b.Rebuild(ctx, l.tenant); errs <- err }()
		}
		l.until("the rebuild waiting", func() bool { return l.waiting() == 1 })
		cancel()
		for range 2 {
			if err := <-errs; !errors.Is(err, context.Canceled) {
				t.Errorf("got %v", err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Rebuild(l.ctx, l.tenant); err != nil {
		t.Error(err)
	}
}
