package store

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

type signInLab struct{ *ssoLab }

func newSignInLab(t *testing.T) signInLab { return signInLab{newSSOLab(t)} }

func (l signInLab) try(account, from string) SignInTry {
	return SignInTry{TenantID: l.tenant, Account: account, From: netip.MustParseAddr(from)}
}

// begin counts a try, and says how long it has to wait if it is not let through.
func (l signInLab) begin(t SignInTry) (SignInCount, time.Duration) {
	l.t.Helper()
	c, err := l.BeginSignIn(l.ctx, t)
	var early *SignInLimited
	if err != nil && !errors.As(err, &early) {
		l.t.Fatal(err)
	}
	if early != nil {
		return c, early.RetryAfter
	}
	return c, 0
}

// wrong is one wrong password, and whether it was looked at.
func (l signInLab) wrong(t SignInTry) bool {
	l.t.Helper()
	c, wait := l.begin(t)
	if wait > 0 {
		return false
	}
	err := l.SignInFailed(l.ctx, t, c, AuditEntry{TenantID: l.tenant, Actor: t.Account, Action: model.AuditLoginFailed, SourceIP: t.From.String()})
	if err != nil {
		l.t.Fatal(err)
	}
	return true
}

// later moves everything that was counted into the past.
func (l signInLab) later(d time.Duration) {
	l.t.Helper()
	l.exec(`UPDATE sign_in_limits SET blocked_until = blocked_until - $2::interval, counted_at = counted_at - $2::interval,
		expires_at = expires_at - $2::interval WHERE tenant_id = $1`, l.tenant, d.String())
}

// hold makes every wait an hour longer, so that none ends while a slow computer is still busy.
func (l signInLab) hold() {
	l.t.Helper()
	l.exec(`UPDATE sign_in_limits SET blocked_until = blocked_until + interval '1 hour' WHERE tenant_id = $1`, l.tenant)
}

// about is whether a total was noticed when it reached its limit. It sinks a little while the
// test runs, so it can take one or two more.
func about(n int64, limit int) bool { return n >= int64(limit) && n <= int64(limit+limit/10) }

func (l signInLab) audits(action string) (n int64) {
	l.t.Helper()
	return l.id(`SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = $2`, l.tenant, action)
}

func TestWaitsGrowAndSuccessEndsThem(t *testing.T) {
	l := newSignInLab(t)
	admin := l.try("Root@Example.invalid", "192.0.2.1")
	for i := 1; i <= pairFree; i++ {
		if !l.wrong(admin) {
			t.Fatalf("refused at try %d", i)
		}
	}
	l.hold()
	if _, wait := l.begin(admin); wait <= 0 {
		t.Fatal("not made to wait")
	}
	l.exec(`UPDATE sign_in_limits SET blocked_until = blocked_until - interval '1 hour' WHERE tenant_id = $1`, l.tenant)
	for i, want := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second} {
		ms := l.id(`SELECT round(EXTRACT(EPOCH FROM blocked_until - counted_at) * 1000) FROM sign_in_limits
			WHERE tenant_id = $1 AND scope = 'pair' AND key LIKE '192.0.2.1 %'`, l.tenant)
		if wait := time.Duration(ms) * time.Millisecond; wait != want {
			t.Fatalf("wait %d is %s, want %s", i+1, wait, want)
		}
		l.later(want)
		if !l.wrong(admin) {
			t.Fatalf("still refused after %s", want)
		}
	}
	for range 40 {
		l.later(longestWait)
		if !l.wrong(admin) {
			t.Fatal("a wait is longer than the longest")
		}
	}

	// Another address is another matter, and so is another account.
	if !l.wrong(l.try("root@example.invalid", "192.0.2.2")) || !l.wrong(l.try("other@example.invalid", "192.0.2.1")) {
		t.Fatal("somebody else was made to wait")
	}

	l.later(longestWait)
	if _, wait := l.begin(admin); wait > 0 {
		t.Fatal("still refused")
	}
	if n, err := l.SignInSucceeded(l.ctx, admin); err != nil || n != pairFree+44 {
		t.Fatalf("%d had failed before, %v", n, err)
	}
	for i := 1; i <= pairFree; i++ {
		if !l.wrong(admin) {
			t.Fatalf("after a success, refused at try %d", i)
		}
	}
	if n := l.id(`SELECT count(*) FROM sign_in_limits WHERE tenant_id = $1 AND scope = 'pair' AND key LIKE '192.0.2.2 %'`, l.tenant); n != 1 {
		t.Error("the success also forgot what came from another address")
	}
	if err := l.ForgetSignIns(l.ctx, l.tenant, "ROOT@example.invalid"); err != nil {
		t.Fatal(err)
	}
	if n := l.id(`SELECT count(*) FROM sign_in_limits WHERE tenant_id = $1 AND (key LIKE '%root%')`, l.tenant); n != 0 {
		t.Errorf("%d rows of the account are left after it was given another password", n)
	}
}

// Every server has a pool of its own, and the tries come in on all of them at once.
func TestTriesAtTheSameMomentAreAllCounted(t *testing.T) {
	l := newSignInLab(t)
	second := newFlowLab(t)
	try := l.try("root@example.invalid", "192.0.2.1")
	var through, refused atomic.Int64
	var all sync.WaitGroup
	start := make(chan struct{})
	for i := range 60 {
		st := l.Store
		if i%2 == 0 {
			st = second.Store
		}
		all.Go(func() {
			<-start
			if st.SignInRefused(l.ctx, try) != nil {
				refused.Add(1)
				return
			}
			c, err := st.BeginSignIn(l.ctx, try)
			var early *SignInLimited
			switch {
			case errors.As(err, &early):
				refused.Add(1)
			case err != nil:
				t.Error(err)
			default:
				through.Add(1)
				if err := st.SignInFailed(l.ctx, try, c, AuditEntry{TenantID: l.tenant, Actor: "x", Action: model.AuditLoginFailed}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	began := time.Now()
	close(start)
	all.Wait()
	if through.Load()+refused.Load() != 60 {
		t.Errorf("%d got through and %d were refused, of 60", through.Load(), refused.Load())
	}
	took := time.Since(began)
	// One more for each wait that ended meanwhile, on a very slow computer.
	want := pairFree + int64(took/firstWait)
	if n := through.Load(); n < pairFree || n > want {
		t.Errorf("%d got through, want %d", n, want)
	}
	// Refusals that ran into the block as it was made are counted by the statement after it,
	// unless the wait was over by then.
	n := l.id(`SELECT unlogged FROM sign_in_limits WHERE tenant_id = $1 AND scope = 'pair'`, l.tenant)
	if n > refused.Load() || (n < refused.Load() && took < firstWait) {
		t.Errorf("%d refusals were counted, want %d", n, refused.Load())
	}
	for scope, limit := range map[string]float64{"account": accountLimit, "address": addressLimit, "everyone": everyoneLimit} {
		// A total sinks while the tries come in, and is rounded here.
		sunk := took.Hours()*limit + 0.5
		n := l.id(`SELECT round(failures) FROM sign_in_limits WHERE tenant_id = $1 AND scope = $2`, l.tenant, scope)
		if n > through.Load() || float64(n) < float64(through.Load())-sunk {
			t.Errorf("the total for %s is %d after %s, want %d", scope, n, took, through.Load())
		}
	}
	if n := l.audits(model.AuditLoginFailed); n != through.Load() {
		t.Errorf("%d entries, want one for each that was looked at", n)
	}
}

func TestAnAttackFromEverywhereDoesNotShutTheOwnerOut(t *testing.T) {
	l := newSignInLab(t)
	got := 0
	for i := range 120 {
		if l.wrong(l.try("root@example.invalid", fmt.Sprintf("198.51.%d.%d", i/200, i%200))) {
			got++
		}
	}
	if got != 120 {
		t.Fatalf("only %d of 120 first tries were looked at", got)
	}
	// Now the account is known to be guessed at, and an address gets less out of it.
	attacker, owner := l.try("root@example.invalid", "203.0.113.1"), l.try("root@example.invalid", "192.0.2.1")
	for i := 1; i <= pairFreeForAccount; i++ {
		if !l.wrong(attacker) {
			t.Fatalf("refused at try %d", i)
		}
	}
	l.hold()
	if l.wrong(attacker) {
		t.Error("a new address has as many tries as ever")
	}
	if _, wait := l.begin(owner); wait > 0 {
		t.Error("the owner of the account cannot sign in")
	}
	if n := l.audits(model.AuditLoginFailed); !about(n, accountLimit) {
		t.Errorf("%d entries for single failures, want %d", n, accountLimit)
	}
	// That there were too many, and ten more.
	if n := l.audits(model.AuditLoginLimited); n != 2 {
		t.Errorf("%d entries for the account, want 2", n)
	}
	// It is over an hour after it ends.
	l.later(time.Hour)
	if by, err := l.signInTotalsLimited(l.ctx, owner); err != nil || len(by) != 0 {
		t.Errorf("still limited an hour later: %v, %v", by, err)
	}
}

func TestOneAddressTryingManyAccounts(t *testing.T) {
	l := newSignInLab(t)
	for i := range 300 {
		if !l.wrong(l.try(fmt.Sprintf("guess%d@example.invalid", i), "192.0.2.1")) {
			t.Fatalf("the first try for account %d was refused", i)
		}
	}
	if n := l.audits(model.AuditLoginFailed); !about(n, addressLimit) {
		t.Errorf("%d entries for single failures, want %d", n, addressLimit)
	}
	// Reached, 10 more, 100 more.
	if n := l.audits(model.AuditLoginLimited); n != 3 {
		t.Errorf("%d entries for the address, want 3", n)
	}
	l.hold()
	if l.wrong(l.try("guess299@example.invalid", "192.0.2.1")) {
		t.Error("a second guess at the same account was looked at")
	}
	// Somebody else behind the same address, who has one slip and then gets it right.
	other := l.try("root@example.invalid", "192.0.2.1")
	if !l.wrong(other) {
		t.Error("shut out by somebody else at the same address")
	}
	l.later(firstWait) // which moves the hour as well, but this one began after it
	if _, wait := l.begin(other); wait > 0 {
		t.Error("shut out by somebody else at the same address")
	}
}

func TestRefusedTriesDoNotFillTheAuditLog(t *testing.T) {
	l := newSignInLab(t)
	try := l.try("root@example.invalid", "192.0.2.1")
	for range pairFree {
		l.wrong(try)
	}
	l.exec(`UPDATE sign_in_limits SET blocked_until = now() + interval '1 hour' WHERE tenant_id = $1 AND scope = 'pair'`, l.tenant)
	for range 150 {
		var early *SignInLimited
		if err := l.SignInRefused(l.ctx, try); !errors.As(err, &early) {
			t.Fatalf("got %v", err)
		}
	}
	// The limit, 10 refused, 100 refused.
	if n := l.audits(model.AuditLoginLimited); n != 3 {
		t.Errorf("%d entries, want 3", n)
	}
	if n := l.id(`SELECT (detail->>'refused_since')::int FROM audit_log WHERE tenant_id = $1 AND action = $2 ORDER BY id DESC LIMIT 1`,
		l.tenant, model.AuditLoginLimited); n != 100 {
		t.Errorf("the last one says %d", n)
	}
	if n := l.audits(model.AuditLoginFailed); n != pairFree {
		t.Errorf("%d entries for single failures, want %d", n, pairFree)
	}
}

func TestAFloodFromEverywhereIsOneEntry(t *testing.T) {
	l := newSignInLab(t)
	l.exec(`INSERT INTO sign_in_limits (tenant_id, scope, key, failures, counted_at, expires_at)
		VALUES ($1, 'everyone', '', $2, now() + interval '1 minute', now() + interval '1 day')`, l.tenant, everyoneLimit-1)
	for i := range 40 {
		if !l.wrong(l.try(fmt.Sprintf("guess%d@example.invalid", i), fmt.Sprintf("192.0.2.%d", i))) {
			t.Fatal("refused")
		}
	}
	if n := l.audits(model.AuditLoginFailed); n != 1 {
		t.Errorf("%d entries for single failures, want 1", n)
	}
	if n := l.audits(model.AuditLoginLimited); n != 2 {
		t.Errorf("%d entries for the flood, want 2", n)
	}
}

func TestRefusalsAtTheProviderDoNotFillTheAuditLog(t *testing.T) {
	l := newSignInLab(t)
	for range ssoLimit + 50 {
		err := l.SSOFailed(l.ctx, l.tenant, netip.MustParseAddr("192.0.2.1"),
			AuditEntry{TenantID: l.tenant, Actor: "unknown", Action: model.AuditLoginFailed})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := l.audits(model.AuditLoginFailed); !about(n, ssoLimit) {
		t.Errorf("%d entries, want %d", n, ssoLimit)
	}
	if n := l.audits(model.AuditLoginLimited); n != 2 {
		t.Errorf("%d entries for the limit, want 2", n)
	}
	// Which has nothing to do with passwords.
	if by, err := l.signInTotalsLimited(l.ctx, l.try("root@example.invalid", "192.0.2.1")); err != nil || len(by) != 0 {
		t.Errorf("got %v, %v", by, err)
	}
}

func TestSignInLimitsAreForgotten(t *testing.T) {
	l := newSignInLab(t)
	try, slip := l.try("root@example.invalid", "192.0.2.1"), l.try("slip@example.invalid", "192.0.2.9")
	for range pairFree {
		l.wrong(try)
	}
	l.wrong(slip)
	left := func() int64 {
		if _, err := l.PruneSignInLimits(l.ctx); err != nil {
			t.Fatal(err)
		}
		return l.id(`SELECT count(*) FROM sign_in_limits WHERE tenant_id = $1 AND scope = 'pair'`, l.tenant)
	}
	if n := left(); n != 2 {
		t.Errorf("%d left at once, want 2", n)
	}
	l.later(2 * time.Hour)
	if n := left(); n != 1 {
		t.Errorf("%d left after two hours, want the long series only", n)
	}
	l.later(24 * time.Hour)
	if n := left(); n != 0 {
		t.Errorf("%d left after a day", n)
	}
	if n := l.id(`SELECT count(*) FROM sign_in_limits WHERE tenant_id = $1`, l.tenant); n != 0 {
		t.Errorf("%d totals left after a day", n)
	}
	// One that has run out and is still there counts for nothing.
	for range pairFree {
		l.wrong(try)
	}
	l.later(24 * time.Hour)
	if c, wait := l.begin(try); wait > 0 || c.Failures != 1 {
		t.Errorf("got %+v and %s", c, wait)
	}
}
