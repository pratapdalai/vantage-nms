package store

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

type ssoLab struct {
	*flowLab
	ctx   context.Context
	vlt   *vault.Vault
	admin User // has a password, and is break-glass
}

func newSSOLab(t *testing.T) *ssoLab {
	l := &ssoLab{flowLab: newFlowLab(t), ctx: context.Background()}
	kek, err := vault.NewLocalKEK("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	l.vlt = vault.New(kek)
	l.admin = l.user("root@example.invalid", RoleAdmin, "hash", true)
	return l
}

func (l *ssoLab) user(email string, role Role, hash string, breakGlass bool) User {
	l.t.Helper()
	u, err := l.CreateUser(l.ctx, User{TenantID: l.tenant, Email: email, DisplayName: email, Role: role, BreakGlass: breakGlass}, hash)
	if err != nil {
		l.t.Fatal(err)
	}
	return u
}

func (l *ssoLab) provider(edit func(*model.SSOProvider)) model.SSOProvider {
	l.t.Helper()
	p := model.SSOProvider{TenantID: l.tenant, Key: fmt.Sprintf("p%d", time.Now().UnixNano()), Name: "Work",
		Issuer: "https://login.example.invalid", ClientID: "c", Enabled: true, CreateAccounts: true,
		RoleMap: []model.RoleGrant{{Group: "admins", Role: "admin"}, {Group: "noc", Role: "operator"}}}
	if edit != nil {
		edit(&p)
	}
	p.Normalise()
	secret := "client-secret"
	p, err := l.SaveSSOProvider(l.ctx, p, &secret, l.vlt)
	if err != nil {
		l.t.Fatal(err)
	}
	return p
}

func person(sub, email string, groups ...string) model.SSOPerson {
	return model.SSOPerson{Subject: sub, Email: email, EmailTrusted: true, Name: "Someone", Groups: groups}
}

func (l *ssoLab) signIn(p model.SSOProvider, who model.SSOPerson, want error) SSOSignIn {
	l.t.Helper()
	r, err := l.SignInSSO(l.ctx, p, who)
	if !errors.Is(err, want) {
		l.t.Fatalf("signing in %s: got %v, want %v", who.Email, err, want)
	}
	return r
}

func (l *ssoLab) version(id int64) int {
	l.t.Helper()
	u, err := l.GetUser(l.ctx, id)
	if err != nil {
		l.t.Fatal(err)
	}
	return u.SessionsVersion
}

func TestSSOProviderSecretStaysSealed(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	if !p.HasSecret {
		t.Fatal("no secret stored")
	}
	if got, err := l.SSOProviderSecret(l.ctx, l.tenant, p.ID, l.vlt); err != nil || got != "client-secret" {
		t.Fatalf("got %q, %v", got, err)
	}
	var plain bool
	if err := l.pool.QueryRow(l.ctx,
		`SELECT convert_from(secret_enc, 'UTF8') LIKE '%client-secret%' FROM sso_providers WHERE id = $1`, p.ID).Scan(&plain); err != nil || plain {
		t.Fatalf("the secret is readable in the database: %v, %v", plain, err)
	}
	// Saving without one leaves it, and an empty one takes it away.
	if p, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt); err != nil || !p.HasSecret {
		t.Fatalf("got %+v, %v", p, err)
	}
	none := ""
	if p, err := l.SaveSSOProvider(l.ctx, p, &none, l.vlt); err != nil || p.HasSecret {
		t.Fatalf("got %+v, %v", p, err)
	}
}

func TestSSOFirstSignIn(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)

	r := l.signIn(p, person("s1", "Asha@Example.invalid", "noc"), nil)
	if !r.Created || r.User.Role != RoleOperator || r.User.Email != "asha@example.invalid" || r.User.PasswordHash() != "" {
		t.Fatalf("got %+v", r)
	}
	// The subject is who they are from here on, whatever becomes of the address.
	again := l.signIn(p, person("s1", "asha.new@example.invalid", "admins"), nil)
	if again.User.ID != r.User.ID || again.Created || again.Linked || again.User.Role != RoleAdmin || again.PreviousRole != RoleOperator {
		t.Fatalf("got %+v", again)
	}
	// Somebody else who is given the old address does not get the account with it.
	l.signIn(p, person("s2", "asha@example.invalid", "admins"), ErrSSOTaken)

	l.signIn(p, person("s3", "nobody@example.invalid", "sales"), ErrSSONoRole)
	l.signIn(p, person("s3", "", "noc"), ErrSSONoAddress)
	l.signIn(p, person("s3", "a b@example.invalid", "noc"), ErrSSONoAddress)
	unproven := person("s3", "x@example.invalid", "noc")
	unproven.EmailTrusted = false
	l.signIn(p, unproven, ErrSSOAddressUnproven)
	if n, _ := l.CountUsers(l.ctx, l.tenant); n != 2 {
		t.Fatalf("%d accounts, want 2: a refused sign-in left one behind", n)
	}
}

func TestSSOLinksAccounts(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(func(p *model.SSOProvider) { p.CreateAccounts = false })
	made := l.user("made@example.invalid", RoleViewer, "", false)

	r := l.signIn(p, person("m", "MADE@example.invalid", "noc"), nil)
	if r.User.ID != made.ID || !r.Linked || r.User.Role != RoleOperator {
		t.Fatalf("got %+v", r)
	}
	l.signIn(p, person("z", "stranger@example.invalid", "noc"), ErrSSONoAccount)
	// The account for emergencies is not one that a provider can let anybody into.
	l.signIn(p, person("b", "root@example.invalid", "admins"), ErrSSOBreakGlass)

	off := l.user("off@example.invalid", RoleViewer, "h", false)
	yes := true
	if _, err := l.UpdateUser(l.ctx, l.tenant, off.ID, UserUpdate{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	l.signIn(p, person("o", "off@example.invalid", "admins"), ErrSSODisabledAccount)
	if ids, err := l.ListIdentities(l.ctx, l.tenant); err != nil || len(ids) != 1 || len(ids[made.ID]) != 1 {
		t.Fatalf("got %+v, %v", ids, err)
	}
}

func TestSSORolesManagedHere(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(func(p *model.SSOProvider) { p.RoleMap = nil; p.DefaultRole = "viewer" })
	r := l.signIn(p, person("s", "a@example.invalid", "admins"), nil)
	if r.User.Role != RoleViewer {
		t.Fatalf("role %s", r.User.Role)
	}
	op := RoleOperator
	if _, err := l.UpdateUser(l.ctx, l.tenant, r.User.ID, UserUpdate{Role: &op}); err != nil {
		t.Fatal(err)
	}
	if r = l.signIn(p, person("s", "a@example.invalid"), nil); r.User.Role != RoleOperator || r.PreviousRole != "" {
		t.Fatalf("a sign-in undid a role that was given here: %+v", r)
	}
}

func TestSSOLosingEveryGroupEndsSessions(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	r := l.signIn(p, person("s", "a@example.invalid", "noc"), nil)
	before := l.version(r.User.ID)
	l.signIn(p, person("s", "a@example.invalid", "sales"), ErrSSONoRole)
	if l.version(r.User.ID) == before {
		t.Fatal("somebody the provider says has no role keeps the sessions they had")
	}
}

func TestSSODomainHoldsEveryTime(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	l.signIn(p, person("s", "a@old.invalid", "noc"), nil)
	p.AllowedDomains = []string{"new.invalid"}
	p, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt)
	if err != nil {
		t.Fatal(err)
	}
	l.signIn(p, person("s", "a@old.invalid", "noc"), ErrSSODomain)
	l.signIn(p, person("s", "a@new.invalid", "noc"), nil)
}

// The one administrator who can sign in is neither demoted nor turned away.
func TestSSOKeepsTheLastAdmin(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	r := l.signIn(p, person("s", "a@example.invalid", "admins"), nil)
	if err := l.DeleteUser(l.ctx, l.tenant, l.admin.ID); err != nil {
		t.Fatal(err)
	}
	for _, groups := range [][]string{{"noc"}, {"sales"}} {
		l.repairs(p, person("s", "a@example.invalid", groups...))
	}
	// And the provider they depend on cannot be turned off under them.
	p.Enabled = false
	if _, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("got %v", err)
	}
	if err := l.DeleteSSOProvider(l.ctx, l.tenant, p.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("got %v", err)
	}
	// An administrator who cannot sign in is no replacement.
	l.user("made@example.invalid", RoleAdmin, "", false)
	if err := l.DeleteUser(l.ctx, l.tenant, r.User.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("got %v", err)
	}
}

func TestSSOProviderOffEndsSessions(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	r := l.signIn(p, person("s", "a@example.invalid", "noc"), nil)
	theirs, mine := l.version(r.User.ID), l.version(l.admin.ID)
	p.Enabled = false
	if _, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt); err != nil {
		t.Fatal(err)
	}
	if l.version(r.User.ID) == theirs || l.version(l.admin.ID) != mine {
		t.Fatal("the wrong sessions were ended")
	}
	p.Enabled = true // as somebody has it who began before it was turned off
	l.signIn(p, person("s", "a@example.invalid", "noc"), ErrNotFound)
}

func TestSSOIssuerCannotChangeUnderPeople(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	p.Issuer = "https://second.example.invalid"
	p, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt)
	if err != nil {
		t.Fatalf("nobody has signed in yet: %v", err)
	}
	l.signIn(p, person("s", "a@example.invalid", "noc"), nil)
	p.Issuer = "https://third.example.invalid"
	if _, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt); !errors.Is(err, ErrSSOInUse) {
		t.Fatalf("got %v", err)
	}
}

func TestRequireSSO(t *testing.T) {
	l := newSSOLab(t)
	on := model.AuthSettings{RequireSSO: true, PublicURL: "https://vantage.example.invalid"}
	want := func(step string, got, want error) {
		t.Helper()
		if !errors.Is(got, want) {
			t.Fatalf("%s: got %v, want %v", step, got, want)
		}
	}
	by := l.user("second@example.invalid", RoleAdmin, "h", false).ID
	want("no provider", l.SaveAuthSettings(l.ctx, l.tenant, by, on), ErrNoProvider)
	p := l.provider(nil)
	want("no address", l.SaveAuthSettings(l.ctx, l.tenant, by, model.AuthSettings{RequireSSO: true}), ErrNoPublicURL)

	// Whoever turns it on has to have shown that it works, with the settings as they are.
	second := person("s2", "second@example.invalid", "admins")
	shown := func(step string, yes bool) {
		t.Helper()
		if got, err := l.SSOShown(l.ctx, l.tenant, by); err != nil || got != yes {
			t.Fatalf("%s: shown is %v, %v", step, got, err)
		}
	}
	want("not signed in", l.SaveAuthSettings(l.ctx, l.tenant, by, on), ErrSSOUnshown)
	l.signIn(p, second, nil)
	shown("signed in", true)
	good := p.RoleMap
	p.RoleMap = []model.RoleGrant{{Group: "wrong", Role: "admin"}}
	p = l.save(p)
	shown("a wrong group", false)
	want("a wrong group", l.SaveAuthSettings(l.ctx, l.tenant, by, on), ErrSSOUnshown)
	p.RoleMap = good
	p = l.save(p)
	want("put right, not tried", l.SaveAuthSettings(l.ctx, l.tenant, by, on), ErrSSOUnshown)
	l.signIn(p, second, nil)

	off, yes, viewer := false, true, RoleViewer
	if _, err := l.UpdateUser(l.ctx, l.tenant, l.admin.ID, UserUpdate{BreakGlass: &off}); err != nil {
		t.Fatal(err)
	}
	want("no break-glass", l.SaveAuthSettings(l.ctx, l.tenant, by, on), ErrNoBreakGlass)
	if s, _ := l.GetAuthSettings(l.ctx, l.tenant); s.RequireSSO {
		t.Fatal("a refused setting was stored")
	}
	if _, err := l.UpdateUser(l.ctx, l.tenant, l.admin.ID, UserUpdate{BreakGlass: &yes}); err != nil {
		t.Fatal(err)
	}
	want("everything there", l.SaveAuthSettings(l.ctx, l.tenant, by, on), nil)
	if u, err := l.GetSessionUser(l.ctx, l.tenant, l.admin.ID); err != nil || !u.RequireSSO || !u.BreakGlass {
		t.Fatalf("got %+v, %v", u, err)
	}

	// It has been on, so nothing is new about it.
	want("on already", l.SaveAuthSettings(l.ctx, l.tenant, l.admin.ID, on), nil)

	// From here on the way in for emergencies cannot be closed, by whichever door.
	for name, up := range map[string]UserUpdate{
		"disabled": {Disabled: &yes}, "demoted": {Role: &viewer}, "unmarked": {BreakGlass: &off},
	} {
		_, err := l.UpdateUser(l.ctx, l.tenant, l.admin.ID, up)
		want(name, err, ErrNoBreakGlass)
	}
	want("deleted", l.DeleteUser(l.ctx, l.tenant, l.admin.ID), ErrNoBreakGlass)
	want("provider deleted", l.DeleteSSOProvider(l.ctx, l.tenant, p.ID), ErrNoProvider)
	if u, _ := l.GetUser(l.ctx, l.admin.ID); u.Disabled || u.Role != RoleAdmin || !u.BreakGlass {
		t.Fatalf("a refused change was made: %+v", u)
	}
}

// Somebody who was let in against the settings has shown the opposite.
func TestRequireSSOIsNotForWhoeverIsShutOut(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	a := l.ordinary(p, person("s1", "asha@example.invalid", "admins"))
	if err := l.DeleteUser(l.ctx, l.tenant, l.admin.ID); err != nil {
		t.Fatal(err)
	}
	l.repairs(p, person("s1", "asha@example.invalid"))
	l.user("glass@example.invalid", RoleAdmin, "hash", true)
	on := model.AuthSettings{RequireSSO: true, PublicURL: "https://vantage.example.invalid"}
	if err := l.SaveAuthSettings(l.ctx, l.tenant, a.ID, on); !errors.Is(err, ErrSSOUnshown) {
		t.Fatalf("got %v", err)
	}
	l.ordinary(p, person("s1", "asha@example.invalid", "admins"))
	if err := l.SaveAuthSettings(l.ctx, l.tenant, a.ID, on); err != nil {
		t.Fatal(err)
	}
}

func TestBreakGlassMark(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	yes := true
	r := l.signIn(p, person("s", "a@example.invalid", "admins"), nil)
	for _, u := range []User{
		r.User,
		l.user("viewer@example.invalid", RoleViewer, "h", false),
		l.user("nopw@example.invalid", RoleAdmin, "", false),
	} {
		if _, err := l.UpdateUser(l.ctx, l.tenant, u.ID, UserUpdate{BreakGlass: &yes}); !errors.Is(err, ErrNotBreakGlass) {
			t.Errorf("%s: got %v", u.Email, err)
		}
	}
}

// Two administrators who remove each other at the same moment must not both succeed. Each
// statement changes another row, so nothing but the lock makes one wait for the other.
func TestLastAdminUnderConcurrency(t *testing.T) {
	l := newSSOLab(t)
	viewer := RoleViewer
	for round := range 25 {
		a := l.user(fmt.Sprintf("a%d@example.invalid", round), RoleAdmin, "h", false)
		b := l.user(fmt.Sprintf("b%d@example.invalid", round), RoleAdmin, "h", false)
		l.exec(`UPDATE users SET role = 'viewer' WHERE tenant_id = $1 AND id NOT IN ($2, $3)`, l.tenant, a.ID, b.ID)
		var wg sync.WaitGroup
		for _, id := range []int64{a.ID, b.ID} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = l.UpdateUser(l.ctx, l.tenant, id, UserUpdate{Role: &viewer})
			}()
		}
		wg.Wait()
		if n, err := l.CountEnabledAdmins(l.ctx, l.tenant); err != nil || n != 1 {
			t.Fatalf("round %d: %d administrators left, %v", round, n, err)
		}
	}
}

// Two first sign-ins of the same person at once make one account.
func TestSSOFirstSignInTwiceAtOnce(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = l.SignInSSO(l.ctx, p, person("s", "a@example.invalid", "noc"))
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	if n, _ := l.CountUsers(l.ctx, l.tenant); n != 2 {
		t.Fatalf("%d accounts", n)
	}
}

func TestSSOClientCannotChangeUnderPeople(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	l.signIn(p, person("s1", "asha@example.invalid", "noc"), nil)
	p.ClientID = "another"
	if _, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt); !errors.Is(err, ErrSSOInUse) {
		t.Fatalf("got %v", err)
	}
	p.ClientID, p.Name = "c", "Renamed"
	if _, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt); err != nil {
		t.Fatal(err)
	}
}

func TestSSOLookalikeAddress(t *testing.T) {
	l := newSSOLab(t)
	l.user("admin.kim@example.invalid", RoleViewer, "hash", false)
	p := l.provider(nil)
	l.signIn(p, person("s1", "adm\u0130n.kim@example.invalid", "noc"), ErrSSONoAddress)
	l.signIn(p, person("s1", "admin.\u212Aim@example.invalid", "noc"), ErrSSONoAddress)
	if r := l.signIn(p, person("s1", "j\u00D6rg@example.invalid", "noc"), nil); !r.Created {
		t.Fatalf("an address with an umlaut is refused: %+v", r)
	}
}

func TestSSOSettingsThatWouldLockAdministratorsOut(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	a := l.signIn(p, person("s1", "asha@example.invalid", "admins"), nil).User
	b := l.signIn(p, person("s2", "bo@example.invalid", "admins"), nil).User
	if err := l.DeleteUser(l.ctx, l.tenant, l.admin.ID); err != nil {
		t.Fatal(err)
	}

	limited := p
	limited.AllowedDomains = []string{"exmaple.invalid"}
	if _, err := l.SaveSSOProvider(l.ctx, limited, nil, l.vlt); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("a mistyped domain shuts out every administrator: %v", err)
	}
	limited.AllowedDomains = []string{"example.invalid"}
	if _, err := l.SaveSSOProvider(l.ctx, limited, nil, l.vlt); err != nil {
		t.Fatal(err)
	}

	if err := l.SaveAuthSettings(l.ctx, l.tenant, a.ID, model.AuthSettings{PublicURL: "https://nms.example.invalid"}); err != nil {
		t.Fatal(err)
	}
	if err := l.SaveAuthSettings(l.ctx, l.tenant, a.ID, model.AuthSettings{}); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("without an address nobody can sign in through a provider: %v", err)
	}

	// The only one left whose address no longer fits is let in all the same.
	if err := l.DeleteUser(l.ctx, l.tenant, b.ID); err != nil {
		t.Fatal(err)
	}
	if r := l.repairs(l.save(limited), person("s1", "asha@new.invalid", "admins")); r.User.ID != a.ID {
		t.Fatalf("got %+v", r)
	}
}

func TestADemotedAdministratorIsNoLongerBreakGlass(t *testing.T) {
	l := newSSOLab(t)
	b := l.user("second@example.invalid", RoleAdmin, "hash", true)
	role, name := RoleViewer, "Second"
	if u, err := l.UpdateUser(l.ctx, l.tenant, b.ID, UserUpdate{DisplayName: &name}); err != nil || !u.BreakGlass {
		t.Fatalf("%+v, %v", u, err)
	}
	if u, err := l.UpdateUser(l.ctx, l.tenant, b.ID, UserUpdate{Role: &role}); err != nil || u.BreakGlass {
		t.Fatalf("%+v, %v", u, err)
	}
}

// twoAdmins has two administrators who can only sign in through a provider, and nobody else.
func (l *ssoLab) twoAdmins(p model.SSOProvider) (a, b User) {
	l.t.Helper()
	a = l.signIn(p, person("s1", "asha@example.invalid", "admins"), nil).User
	b = l.signIn(p, person("s2", "bo@example.invalid", "admins"), nil).User
	if err := l.DeleteUser(l.ctx, l.tenant, l.admin.ID); err != nil {
		l.t.Fatal(err)
	}
	return a, b
}

func (l *ssoLab) save(p model.SSOProvider) model.SSOProvider {
	l.t.Helper()
	p, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt)
	if err != nil {
		l.t.Fatal(err)
	}
	return p
}

// wait makes everything that is known about how people signed in older.
func (l *ssoLab) wait(d time.Duration) {
	l.t.Helper()
	l.exec(`UPDATE user_identities SET vouched_at = vouched_at - make_interval(secs => $2)
		WHERE tenant_id = $1`, l.tenant, d.Seconds())
	l.exec(`UPDATE users SET last_login_at = last_login_at - make_interval(secs => $2)
		WHERE tenant_id = $1`, l.tenant, d.Seconds())
}

// repairs signs in an administrator whom the settings shut out, and who is let in to correct
// them.
func (l *ssoLab) repairs(p model.SSOProvider, who model.SSOPerson) SSOSignIn {
	l.t.Helper()
	r := l.signIn(p, who, nil)
	if r.User.Role != RoleAdmin || r.Repair == nil || r.PreviousRole != "" {
		l.t.Fatalf("%s is not let in to correct the settings: %+v", who.Email, r)
	}
	l.needed(p, r.User, true)
	return r
}

// needed checks whether a session goes on that is only for correcting p.
func (l *ssoLab) needed(p model.SSOProvider, u User, want bool) {
	l.t.Helper()
	if got, err := l.RepairNeeded(l.ctx, p.ID, u.ID); err != nil || got != want {
		l.t.Fatalf("a session of %s that is only for correcting the settings goes on: %v, %v; want %v", u.Email, got, err, want)
	}
}

// ordinary signs in an administrator against whom there is nothing.
func (l *ssoLab) ordinary(p model.SSOProvider, who model.SSOPerson) User {
	l.t.Helper()
	r := l.signIn(p, who, nil)
	if r.User.Role != RoleAdmin || r.Repair != nil || r.PreviousRole != "" {
		l.t.Fatalf("%s is not let in as an administrator: %+v", who.Email, r)
	}
	return r.User
}

// undecided signs in an administrator who is turned away because of why, and loses nothing.
func (l *ssoLab) undecided(p model.SSOProvider, who model.SSOPerson, why error) {
	l.t.Helper()
	was, err := l.GetUserByEmail(l.ctx, l.tenant, who.Email)
	if err != nil {
		l.t.Fatal(err)
	}
	if _, err := l.SignInSSO(l.ctx, p, who); !errors.Is(err, ErrSSOUndecided) || (why != nil && !errors.Is(err, why)) {
		l.t.Fatalf("signing in %s: got %v, want %v and %v", who.Email, err, ErrSSOUndecided, why)
	}
	if u, err := l.GetUser(l.ctx, was.ID); err != nil || u.Role != was.Role || u.SessionsVersion != was.SessionsVersion {
		l.t.Fatalf("the account was changed: %+v, %v", u, err)
	}
}

// turnedAway signs in somebody to whom the settings are applied with all that follows.
func (l *ssoLab) turnedAway(p model.SSOProvider, who model.SSOPerson, why error) {
	l.t.Helper()
	if _, err := l.SignInSSO(l.ctx, p, who); !errors.Is(err, why) || errors.Is(err, ErrSSOUndecided) {
		l.t.Fatalf("signing in %s: got %v, want only %v", who.Email, err, why)
	}
}

const aNight = longestSession + time.Minute

// A mistyped group turns every administrator away. As long as one of them may still be signed
// in, nobody is let in against the settings. After that all of them are, to correct them.
func TestSSOTwoAdministratorsWithoutAGroup(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	a, b := l.twoAdmins(p)
	asha, bo := person("s1", "asha@example.invalid", "admins"), person("s2", "bo@example.invalid", "admins")
	good := p.RoleMap
	p.RoleMap = []model.RoleGrant{{Group: "admisn", Role: "admin"}}
	p = l.save(p)
	l.undecided(p, bo, ErrSSONoRole)
	l.undecided(p, asha, ErrSSONoRole)

	l.wait(aNight)
	l.repairs(p, bo)
	// However often the one comes back, that does not keep out the other.
	for range 3 {
		l.wait(50 * time.Minute)
		l.repairs(p, bo)
	}
	l.repairs(p, asha)
	l.needed(p, b, true)
	// And none is let go for the sake of the other, who cannot sign in.
	viewer, yes := RoleViewer, true
	for name, err := range map[string]error{
		"deleted":  l.DeleteUser(l.ctx, l.tenant, b.ID),
		"demoted":  second(l.UpdateUser(l.ctx, l.tenant, b.ID, UserUpdate{Role: &viewer})),
		"disabled": second(l.UpdateUser(l.ctx, l.tenant, b.ID, UserUpdate{Disabled: &yes})),
	} {
		if !errors.Is(err, ErrLastAdmin) {
			t.Errorf("%s: got %v", name, err)
		}
	}

	// With the group put right both are administrators as before. The first who comes back
	// ends what the other was let in for.
	p.RoleMap = good
	p = l.save(p)
	l.needed(p, b, true)
	l.ordinary(p, asha)
	l.needed(p, b, false)
	l.needed(p, a, false)
	if err := l.DeleteUser(l.ctx, l.tenant, b.ID); err != nil {
		t.Fatalf("the first counts again: %v", err)
	}
	l.needed(p, b, false)
}

func second[T any](_ T, err error) error { return err }

// One who can no longer sign in may be removed, whatever became of the others.
func TestSSOARefusedAdministratorCanBeRemoved(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	a, _ := l.twoAdmins(p)
	before := l.version(a.ID)
	l.turnedAway(p, person("s1", "asha@example.invalid", "sales"), ErrSSONoRole)
	if l.version(a.ID) == before {
		t.Fatal("the provider removed them, and their sessions go on")
	}
	if err := l.DeleteUser(l.ctx, l.tenant, a.ID); err != nil {
		t.Fatal(err)
	}
}

// Every address changes at the provider, and the limit still names the old domain. The
// addresses stored here are all inside it.
func TestSSOTwoAdministratorsWithNewAddresses(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(func(p *model.SSOProvider) { p.AllowedDomains = []string{"example.invalid"} })
	_, b := l.twoAdmins(p)
	l.turnedAway(p, person("s1", "asha@renamed.invalid", "admins"), ErrSSODomain)
	l.signIn(p, person("s2", "bo@renamed.invalid", "admins"), ErrSSODomain)
	l.wait(aNight)
	l.repairs(p, person("s2", "bo@renamed.invalid", "admins"))
	// Who can then put it right, for everybody.
	p.AllowedDomains = []string{"renamed.invalid"}
	p = l.save(p)
	l.ordinary(p, person("s1", "asha@renamed.invalid", "admins"))
	l.needed(p, b, false)
}

// The limit was accepted because it fits one administrator. That one cannot be let go for the
// sake of others whom it shuts out.
func TestSSOAdministratorsOutsideOfTheDomains(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	a, _ := l.twoAdmins(p)
	b := l.signIn(p, person("s3", "bo@Other.invalid", "admins"), nil).User
	c := l.signIn(p, person("s4", "cy@other.invalid", "admins"), nil).User
	l.exec(`DELETE FROM users WHERE tenant_id = $1 AND email = 'bo@example.invalid'`, l.tenant)
	p.AllowedDomains = []string{"example.invalid"}
	p = l.save(p)

	if err := l.DeleteUser(l.ctx, l.tenant, a.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("got %v", err)
	}
	l.ordinary(p, person("s1", "asha@example.invalid", "admins"))
	l.turnedAway(p, person("s3", "bo@other.invalid", "admins"), ErrSSODomain)
	if err := l.DeleteUser(l.ctx, l.tenant, b.ID); err != nil {
		t.Fatal(err)
	}

	// Removed all the same, as in the database, the one who is left is let in.
	l.exec(`DELETE FROM users WHERE id = $1`, a.ID)
	if r := l.repairs(p, person("s4", "cy@other.invalid", "admins")); r.User.ID != c.ID {
		t.Fatalf("got %+v", r)
	}
}

// Neither is anybody at another provider who would be turned away there.
func TestSSOTurningOffTheProviderOfTheOnlyOneLeft(t *testing.T) {
	l := newSSOLab(t)
	p, other := l.provider(nil), l.provider(nil)
	l.signIn(p, person("s1", "asha@example.invalid", "admins"), nil)
	l.signIn(other, person("t1", "bo@example.invalid", "admins"), nil)
	if err := l.DeleteUser(l.ctx, l.tenant, l.admin.ID); err != nil {
		t.Fatal(err)
	}
	l.signIn(other, person("t1", "bo@example.invalid", "sales"), ErrSSONoRole)
	p.Enabled = false
	if _, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("got %v", err)
	}
	l.signIn(other, person("t1", "bo@example.invalid", "admins"), nil)
	if _, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt); err != nil {
		t.Fatal(err)
	}
}

// An administrator who has left the company was let in the last time, and is the one of whom
// nobody will ever learn that the settings shut them out. They keep the rest out for no longer
// than they could still be signed in.
func TestSSOAnAdministratorWhoHasLeftDoesNotCount(t *testing.T) {
	for name, wrong := range map[string]func(*model.SSOProvider){
		"group":                    func(p *model.SSOProvider) { p.RoleMap[0].Group = "admisn" },
		"group, others are viewer": func(p *model.SSOProvider) { p.RoleMap[0].Group, p.DefaultRole = "admisn", "viewer" },
		"claim":                    func(p *model.SSOProvider) { p.GroupsClaim = "gruops" },
	} {
		t.Run(name, func(t *testing.T) {
			l := newSSOLab(t)
			p := l.provider(nil)
			l.twoAdmins(p) // the first is the one who leaves
			l.ordinary(p, person("s3", "cy@example.invalid", "admins"))
			wrong(&p)
			p = l.save(p)
			who := func(sub, email string) model.SSOPerson {
				if p.GroupsClaim != "groups" {
					return person(sub, email)
				}
				return person(sub, email, "admins")
			}
			l.undecided(p, who("s2", "bo@example.invalid"), nil)
			l.wait(aNight)
			l.repairs(p, who("s2", "bo@example.invalid"))
			l.repairs(p, who("s3", "cy@example.invalid"))
		})
	}
	t.Run("at another provider", func(t *testing.T) {
		l := newSSOLab(t)
		p, other := l.provider(nil), l.provider(nil)
		l.signIn(other, person("t1", "asha@example.invalid", "admins"), nil)
		l.signIn(p, person("s2", "bo@example.invalid", "admins"), nil)
		if err := l.DeleteUser(l.ctx, l.tenant, l.admin.ID); err != nil {
			t.Fatal(err)
		}
		l.turnedAway(p, person("s2", "bo@example.invalid"), ErrSSONoRole)
		l.ordinary(p, person("s2", "bo@example.invalid", "admins"))
		p.RoleMap[0].Group = "admisn"
		p = l.save(p)
		l.undecided(p, person("s2", "bo@example.invalid", "admins"), ErrSSONoRole)
		l.wait(aNight)
		l.repairs(p, person("s2", "bo@example.invalid", "admins"))
	})
	t.Run("domain", func(t *testing.T) {
		l := newSSOLab(t)
		p := l.provider(nil)
		l.twoAdmins(p)
		l.signIn(p, person("s3", "cy@other.invalid", "admins"), nil)
		l.exec(`DELETE FROM users WHERE tenant_id = $1 AND email = 'bo@example.invalid'`, l.tenant)
		p.AllowedDomains = []string{"example.invalid"} // which fits only the one who has left
		p = l.save(p)
		l.undecided(p, person("s3", "cy@other.invalid", "admins"), ErrSSODomain)
		l.wait(aNight)
		l.repairs(p, person("s3", "cy@other.invalid", "admins"))
	})
	t.Run("and the role is not lost to them", func(t *testing.T) {
		// The one who left was let in this morning, but by settings that hold no more. That is
		// not enough for the other to be demoted, or nobody would be left for good.
		l := newSSOLab(t)
		p := l.provider(func(p *model.SSOProvider) { p.DefaultRole = "viewer" })
		l.twoAdmins(p)
		p.RoleMap = append(p.RoleMap[1:2:2], model.RoleGrant{Group: "platform", Role: "admin"})
		p = l.save(p)
		l.ordinary(p, person("s2", "bo@example.invalid", "platform"))
		l.undecided(p, person("s2", "bo@example.invalid", "renamed"), nil)
		l.wait(aNight)
		l.repairs(p, person("s2", "bo@example.invalid", "renamed"))
	})
}

// Somebody whom the provider has rightly removed gets nothing out of the rule for
// administrators who are shut out while another one surely can sign in. When that is not known,
// they may get in to the settings, and from there have no power over the others.
func TestSSOARemovedAdministratorStaysOut(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(func(p *model.SSOProvider) { p.AllowedDomains = []string{"example.invalid"} })
	a, b := l.twoAdmins(p)
	removed, other := person("s1", "asha@example.invalid", "sales"), person("s2", "bo@example.invalid", "admins")

	// Changes that keep nobody out are no new chance, not even for somebody who has not been
	// turned away before.
	good := p.RoleMap
	p.Name, p.SessionHours = "Renamed", 4
	p.RoleMap = append(p.RoleMap, model.RoleGrant{Group: "helpdesk", Role: "viewer"}, model.RoleGrant{Group: "root", Role: "admin"})
	p.AllowedDomains = append(p.AllowedDomains, "second.invalid")
	p.CreateAccounts = false
	p = l.save(p)
	secret := "another"
	p, err := l.SaveSSOProvider(l.ctx, p, &secret, l.vlt)
	if err != nil {
		t.Fatal(err)
	}
	l.wait(vouchedFor - time.Hour)
	l.turnedAway(p, removed, ErrSSONoRole)
	p.Name = "Once more"
	p = l.save(p)
	l.turnedAway(p, removed, ErrSSONoRole)

	// Neither is one that can keep somebody out, until nobody who was let in before it can
	// still be signed in.
	l.ordinary(p, other)
	p.RoleMap = []model.RoleGrant{{Group: "wrong", Role: "admin"}}
	p = l.save(p)
	l.undecided(p, removed, ErrSSONoRole)
	l.wait(aNight)
	l.repairs(p, removed)

	// They do not count as an administrator who can sign in, so the other is not removable
	// because of them, not even after a change that may let them in ...
	yes, viewer := true, RoleViewer
	for name, err := range map[string]error{
		"deleted":  l.DeleteUser(l.ctx, l.tenant, b.ID),
		"demoted":  second(l.UpdateUser(l.ctx, l.tenant, b.ID, UserUpdate{Role: &viewer})),
		"disabled": second(l.UpdateUser(l.ctx, l.tenant, b.ID, UserUpdate{Disabled: &yes})),
	} {
		if !errors.Is(err, ErrLastAdmin) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// ... the other one gets in just as well, and with that they are out.
	l.repairs(p, other)
	l.needed(p, a, true)
	p.RoleMap = good
	p = l.save(p)
	l.ordinary(p, other)
	l.needed(p, a, false)
	l.turnedAway(p, removed, ErrSSONoRole)
}

// The address is taken from the wrong claim, and with the repair the wrong address has become
// the one that is known. Putting the claim right must not be refused because of it.
func TestSSOAWrongClaimForTheAddressCanBePutRight(t *testing.T) {
	for _, wrong := range []string{"asha@corp.invalid", "asha"} {
		l := newSSOLab(t)
		p := l.provider(func(p *model.SSOProvider) { p.AllowedDomains = []string{"example.invalid"}; p.EmailClaim = "email" })
		l.ordinary(p, person("s1", "asha@example.invalid", "admins"))
		if err := l.DeleteUser(l.ctx, l.tenant, l.admin.ID); err != nil {
			t.Fatal(err)
		}
		p.EmailClaim = "upn"
		p = l.save(p)
		l.repairs(p, person("s1", wrong, "admins"))
		// Another mistake can be made and put right as well.
		p.EmailClaim = "mail"
		p = l.save(p)
		l.repairs(p, person("s1", wrong, "admins"))
		p.EmailClaim = "email"
		p = l.save(p)
		l.ordinary(p, person("s1", "asha@example.invalid", "admins"))
		// From here there is somebody to lose again.
		p.AllowedDomains = []string{"exmaple.invalid"}
		if _, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("a mistyped domain shuts out the only administrator: %v", err)
		}
	}
}

// A session for correcting the settings ends when it is not needed any more, whatever the
// reason, and does not end because of somebody who is no administrator.
func TestSSOARepairEnds(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	other := l.provider(nil)
	a := l.ordinary(p, person("s1", "asha@example.invalid", "admins"))
	if err := l.DeleteUser(l.ctx, l.tenant, l.admin.ID); err != nil {
		t.Fatal(err)
	}
	p.RoleMap[0].Group = "platform"
	p = l.save(p)
	l.repairs(p, person("s1", "asha@example.invalid", "admins"))
	l.signIn(p, person("s9", "op@example.invalid", "noc"), nil)
	l.needed(p, a, true)

	// Somebody with a password, though not one who is disabled.
	b := l.user("bo@example.invalid", RoleAdmin, "hash", false)
	l.needed(p, a, false)
	l.exec(`UPDATE users SET disabled = TRUE WHERE id = $1`, b.ID)
	l.needed(p, a, true)
	// Somebody at another provider.
	l.ordinary(other, person("t3", "cy@example.invalid", "admins"))
	l.needed(p, a, false)
	l.exec(`DELETE FROM users WHERE tenant_id = $1 AND email = 'cy@example.invalid'`, l.tenant)
	l.needed(p, a, true)
	// The person, once the settings let them in.
	l.ordinary(p, person("s1", "asha@example.invalid", "platform"))
	l.needed(p, a, false)
	l.repairs(p, person("s1", "asha@example.invalid", "admins"))
	// Or not having the role any more.
	l.exec(`UPDATE users SET role = 'viewer' WHERE id = $1`, a.ID)
	l.needed(p, a, false)
}

// What is changed at the provider is not known here. Whoever was last let in counts for a
// while, and not for ever.
func TestSSOAGroupRenamedAtTheProvider(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	l.twoAdmins(p)
	b := person("s2", "bo@example.invalid", "administrators")
	l.wait(vouchedFor - time.Hour)
	l.turnedAway(p, b, ErrSSONoRole)
	l.wait(2 * time.Hour)
	l.repairs(p, b)
}

// Somebody whom a provider does not know yet may have been given the address of an administrator
// there, and has shown nothing else.
func TestSSOAStrangerWithTheAddressOfTheOnlyAdministrator(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	other := l.provider(func(p *model.SSOProvider) {
		p.RoleMap = append(p.RoleMap, model.RoleGrant{Group: "staff", Role: "viewer"})
	})
	a := l.ordinary(p, person("s1", "asha@example.invalid", "admins"))
	if err := l.DeleteUser(l.ctx, l.tenant, l.admin.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		l.turnedAway(other, person("t1", "asha@example.invalid"), ErrSSONoRole)
		l.turnedAway(other, person("t1", "asha@example.invalid", "staff"), ErrSSOOnlyAdmin)
		l.turnedAway(other, unreadable("t1", "asha@example.invalid"), errUnreadable)
		if ids, err := l.ListIdentities(l.ctx, l.tenant); err != nil || len(ids[a.ID]) != 1 {
			t.Fatalf("they were linked: %+v, %v", ids, err)
		}
		if u, err := l.GetUser(l.ctx, a.ID); err != nil || u.Role != RoleAdmin || u.SessionsVersion != a.SessionsVersion {
			t.Fatalf("the account was changed: %+v, %v", u, err)
		}
		l.wait(vouchedFor + time.Hour)
	}
	// The administrator can still use the other one, and is linked with the right group.
	l.ordinary(p, person("s1", "asha@example.invalid", "admins"))
	if r := l.signIn(other, person("t1", "asha@example.invalid", "admins"), nil); !r.Linked || r.Repair != nil || r.User.Role != RoleAdmin {
		t.Fatalf("got %+v", r)
	}
}

// Somebody who came through one provider has shown nothing about the settings of another.
func TestSSOAMistakeAtAnotherProvider(t *testing.T) {
	l := newSSOLab(t)
	p, q := l.provider(nil), l.provider(nil)
	asha, vik := person("s1", "asha@example.invalid", "admins"), person("t2", "vik@example.invalid", "admins")
	l.ordinary(p, asha)
	l.ordinary(q, vik)
	if err := l.DeleteUser(l.ctx, l.tenant, l.admin.ID); err != nil {
		t.Fatal(err)
	}
	p.RoleMap[0].Group = "admisn"
	p = l.save(p)
	l.ordinary(q, vik)
	l.undecided(p, asha, ErrSSONoRole)
	p.RoleMap[0].Group = "admni" // corrected, but not quite, by somebody who then falls ill
	p = l.save(p)
	l.undecided(p, asha, ErrSSONoRole)
	l.wait(aNight)
	l.repairs(p, asha)
}

var errUnreadable = errors.New("the groups cannot be read")

func unreadable(sub, email string) model.SSOPerson {
	who := person(sub, email)
	who.GroupsErr = errUnreadable
	return who
}

func TestSSOGroupsThatCannotBeRead(t *testing.T) {
	l := newSSOLab(t)
	// With a role for everybody else, reading them as none would demote people.
	p := l.provider(func(p *model.SSOProvider) { p.DefaultRole = "viewer" })
	made := l.user("made@example.invalid", RoleOperator, "", false)
	l.signIn(p, unreadable("s7", "made@example.invalid"), errUnreadable)
	l.signIn(p, unreadable("s8", "new@example.invalid"), errUnreadable)
	if n, _ := l.CountUsers(l.ctx, l.tenant); n != 2 {
		t.Fatalf("%d accounts: one was made for somebody whose role is not known", n)
	}
	if ids, err := l.ListIdentities(l.ctx, l.tenant); err != nil || len(ids[made.ID]) != 0 {
		t.Fatalf("an account was linked: %+v, %v", ids, err)
	}

	a, b := l.twoAdmins(p)
	before := l.version(a.ID)
	l.turnedAway(p, unreadable("s1", "asha@example.invalid"), errUnreadable)
	if u, err := l.GetUser(l.ctx, a.ID); err != nil || u.Role != RoleAdmin || u.SessionsVersion != before {
		t.Fatalf("the provider did not say that they lost anything: %+v, %v", u, err)
	}
	// Who does not count as somebody who can sign in, only as one who may still be there.
	l.undecided(p, person("s2", "bo@example.invalid", "sales"), nil)
	if err := l.DeleteUser(l.ctx, l.tenant, b.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("got %v", err)
	}
	l.wait(aNight)
	l.repairs(p, person("s2", "bo@example.invalid", "sales"))
	if r := l.repairs(p, unreadable("s1", "asha@example.invalid")); !errors.Is(r.Repair, errUnreadable) {
		t.Fatalf("got %+v", r)
	}
	l.ordinary(p, person("s2", "bo@example.invalid", "admins"))
	l.turnedAway(p, unreadable("s1", "asha@example.invalid"), errUnreadable)
	// Nothing of it matters where groups decide nothing.
	p.RoleMap = nil
	p = l.save(p)
	l.ordinary(p, unreadable("s1", "asha@example.invalid"))
}

// The address is not in the token, and the provider does not answer when asked for it. It is
// needed only where the mail domains are limited, and nobody has said that it is a wrong one.
func TestSSOAnAddressThatCannotBeRead(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(func(p *model.SSOProvider) { p.AllowedDomains = []string{"example.invalid"} })
	a, b := l.twoAdmins(p)
	down := errors.New("the user information cannot be read")
	nobody := func(sub string) model.SSOPerson {
		return model.SSOPerson{Subject: sub, Groups: []string{"admins"}, InfoErr: down}
	}
	l.turnedAway(p, nobody("s8"), ErrSSONoAddress)
	l.turnedAway(p, nobody("s8"), down)
	l.turnedAway(p, nobody("s1"), down)

	l.exec(`DELETE FROM users WHERE id = $1`, b.ID)
	if r := l.repairs(p, nobody("s1")); !errors.Is(r.Repair, down) {
		t.Fatalf("got %+v", r)
	}
	p.AllowedDomains = []string{}
	p = l.save(p)
	l.ordinary(p, nobody("s1"))
	if ids, err := l.ListIdentities(l.ctx, l.tenant); err != nil || len(ids[a.ID]) != 1 || ids[a.ID][0].Email != "asha@example.invalid" {
		t.Fatalf("the address that was known is gone: %+v, %v", ids, err)
	}
}

// Somebody with a password can use that, so they are not let in past the settings. And the
// session in which a change is tried out, as the page advises, is not ended by it.
func TestSSOAPasswordIsAnotherWayIn(t *testing.T) {
	for _, others := range []string{"", "viewer"} {
		t.Run("the others are "+others, func(t *testing.T) {
			l := newSSOLab(t)
			p := l.provider(func(p *model.SSOProvider) { p.DefaultRole = others })
			a, b := l.twoAdmins(p)
			asha, bo := person("s1", "asha@example.invalid", "admins"), person("s2", "bo@example.invalid", "admins")
			if _, err := l.SetUserPassword(l.ctx, l.tenant, a.ID, "hash"); err != nil {
				t.Fatal(err)
			}
			good := p.RoleMap
			p.RoleMap = []model.RoleGrant{{Group: "wrong", Role: "admin"}}
			p = l.save(p)
			l.undecided(p, bo, nil)
			l.undecided(p, bo, nil)
			l.undecided(p, asha, nil)
			l.turnedAway(p, unreadable("s1", "asha@example.invalid"), errUnreadable)

			// Another is let in with what holds now, so it is known to work.
			p.RoleMap = append(good[:1:1], model.RoleGrant{Group: "wrong", Role: "admin"})
			p = l.save(p)
			l.ordinary(p, asha)
			before := l.version(b.ID)
			applied := func(who model.SSOPerson) {
				t.Helper()
				r, err := l.SignInSSO(l.ctx, p, who)
				if others == "" {
					if !errors.Is(err, ErrSSONoRole) || errors.Is(err, ErrSSOUndecided) || l.version(b.ID) == before {
						t.Fatalf("got %+v, %v, and their sessions are %d after %d", r, err, l.version(b.ID), before)
					}
				} else if err != nil || r.User.Role != RoleViewer || r.PreviousRole != RoleAdmin || r.Repair != nil {
					t.Fatalf("got %+v, %v", r, err)
				}
			}
			applied(person("s2", "bo@example.invalid", "sales"))

			// Or no session of theirs is left in which it could be undone.
			l.exec(`UPDATE users SET role = 'admin' WHERE id = $1`, b.ID)
			l.ordinary(p, bo)
			p.RoleMap = []model.RoleGrant{{Group: "platform", Role: "admin"}}
			p = l.save(p)
			l.undecided(p, bo, nil)
			l.wait(aNight)
			before = l.version(b.ID)
			applied(bo)

			// They may have used a password for the session that is open, and not have come
			// through the provider for days.
			l.exec(`UPDATE users SET role = 'admin', password_hash = 'hash', last_login_at = now() WHERE id = $1`, b.ID)
			l.undecided(p, bo, nil)

			// The only one there is loses nothing, however long it takes them.
			l.exec(`DELETE FROM users WHERE id = $1`, b.ID)
			l.wait(vouchedFor + time.Hour)
			l.undecided(p, asha, nil)
		})
	}
}

// The first try of a provider that was just set up, by the administrator who did it with a
// password. It must not cost them the role either.
func TestSSOTryingANewProvider(t *testing.T) {
	l := newSSOLab(t)
	a := l.user("asha@example.invalid", RoleAdmin, "hash", false)
	if err := l.TouchLogin(l.ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	p := l.provider(func(p *model.SSOProvider) { p.RoleMap[0].Group, p.DefaultRole = "admisn", "viewer" })
	l.undecided(p, person("s1", "asha@example.invalid", "admins"), nil)
	if ids, err := l.ListIdentities(l.ctx, l.tenant); err != nil || len(ids[a.ID]) != 0 {
		t.Fatalf("they were linked: %+v, %v", ids, err)
	}
	p.RoleMap[0].Group = "admins"
	p = l.save(p)
	l.ordinary(p, person("s1", "asha@example.invalid", "admins"))
}

// The provider was asked with the settings from before, by somebody who was at its sign-in page
// while they were changed.
func TestSSOSettingsChangedDuringASignIn(t *testing.T) {
	l := newSSOLab(t)
	old := l.provider(nil)
	l.signIn(old, person("s1", "asha@example.invalid", "noc"), nil)
	p := old
	p.RoleMap = []model.RoleGrant{{Group: "platform", Role: "admin"}}
	p = l.save(p)
	l.signIn(old, person("s1", "asha@example.invalid", "admins"), ErrSSOChanged)
	l.signIn(p, person("s1", "asha@example.invalid", "platform"), nil)
}

// Sign-ins, settings, passwords and time in any order, at two providers, held against the rule
// in the comment of SignInSSO. The test keeps the rule once more, and besides checks what is to
// come of it:
//
//  1. If no administrator has a password and nobody gets in, then 12 hours after a change that can
//     keep people out, and otherwise 30 days after, the first administrator who comes back does.
//     Whoever was let in to correct the settings meanwhile, however often, makes no difference.
//  2. A session for correcting the settings ends as soon as another administrator counts.
//  3. Somebody whom a provider does not know yet is not let in as an administrator, and does
//     not take the role from the only one.
func TestSSOSomebodyAlwaysGetsIn(t *testing.T) {
	l := newSSOLab(t)
	ps := []model.SSOProvider{l.provider(nil), l.provider(nil)}
	l.twoAdmins(ps[0])
	names := []string{"asha@example.invalid", "bo@example.invalid", "cy@other.invalid", "di@other.invalid"}

	// Who is known where, and what the test knows about it.
	type way struct{ who, at int }
	type past struct {
		vouched  time.Duration // when they were last let in as an administrator, on the test's clock
		ever     bool          // whether they were, or false once their sessions were ended
		holds    bool          // and nothing was changed since
		repaired time.Duration // when they were last let in to correct the settings
		repairs  bool
	}
	ways := []way{{0, 0}, {1, 0}, {1, 1}, {2, 1}, {3, 0}}
	known := map[way]*past{}
	person := func(w way, groups ...string) model.SSOPerson {
		return person(fmt.Sprintf("s%d", w.who+1), names[w.who], groups...)
	}
	for _, w := range ways {
		l.signIn(ps[w.at], person(w, "admins"), nil)
		known[w] = &past{ever: true, holds: true}
	}
	ids := make([]int64, len(names))
	for k, email := range names {
		u, err := l.GetUserByEmail(l.ctx, l.tenant, email)
		if err != nil {
			t.Fatal(err)
		}
		ids[k] = u.ID
	}

	var clock time.Duration
	password := make([]bool, len(names))
	type others struct{ password, vouched, here, present bool }
	about := func(w way) (o others) {
		for k := range names {
			o.password = o.password || k != w.who && password[k] && l.role(names[k]) == RoleAdmin
		}
		for v, h := range known {
			if v.who == w.who || !h.ever || l.role(names[v.who]) != RoleAdmin {
				continue
			}
			vouched := h.holds && clock-h.vouched < vouchedFor
			o.vouched = o.vouched || vouched
			o.here = o.here || vouched && v.at == w.at
			o.present = o.present || clock-h.vouched < longestSession
		}
		return o
	}
	login := make([]time.Duration, len(names)) // when they last signed in, as whatever
	present := func(who int) bool {
		if password[who] && clock-login[who] < longestSession {
			return true
		}
		for v, h := range known {
			if v.who == who && h.ever && clock-h.vouched < longestSession {
				return true
			}
		}
		return false
	}

	const seed = 7
	rnd := rand.New(rand.NewPCG(2, seed))
	seen := map[string]int{}
	pass := func(d time.Duration) { l.wait(d); clock += d }

	// come is one sign-in, held against the rule. It returns whether the person got in as an
	// administrator, for whatever.
	come := func(round int, w way, who model.SSOPerson) bool {
		p, h, o := ps[w.at], known[w], about(w)
		admin, before := l.role(names[w.who]) == RoleAdmin, l.version(ids[w.who])
		role := Role(p.RoleFor(who.Groups))
		sure := o.password || o.vouched
		var against error
		switch {
		case !p.DomainAllowed(who.Email):
			against = ErrSSODomain
		case who.GroupsErr != nil:
			against = errUnreadable
		case role == "":
			against = ErrSSONoRole
		}
		var want string
		switch {
		case against == nil && role == RoleAdmin:
			want = "let in"
		case admin && !sure && !o.present && !password[w.who]:
			want = "repairs"
		case admin && against != errUnreadable && !(sure && (h.holds || o.here || !present(w.who))):
			want = "undecided"
		case against != nil:
			want = "turned away"
		case admin:
			want = "demoted"
		default:
			want = "lower role"
		}

		r, err := l.SignInSSO(l.ctx, p, who)
		var got string
		switch now := l.role(names[w.who]); {
		case errors.Is(err, ErrSSOUndecided):
			got = "undecided"
		case err != nil && !errors.Is(err, ErrSSONoRole) && !errors.Is(err, ErrSSODomain) && !errors.Is(err, errUnreadable):
			t.Fatal(err)
		case err != nil:
			got = "turned away"
		case r.Repair != nil && now == RoleAdmin:
			got = "repairs"
		case now == RoleAdmin:
			got = "let in"
		case r.PreviousRole == RoleAdmin:
			got = "demoted"
		default:
			got = "lower role"
		}
		ended := l.version(ids[w.who]) != before
		if got != want || ended != (want == "turned away" && against == ErrSSONoRole) {
			t.Fatalf("round %d: %s at %d with %v, %v: %s, sessions ended: %v; want %s. The answer was %+v, %v; the settings "+
				"are %+v, %q, %v; before: %+v, role admin: %v, others: %+v",
				round, who.Email, w.at, who.Groups, who.GroupsErr, got, ended, want, r, err,
				p.RoleMap, p.DefaultRole, p.AllowedDomains, *h, admin, o)
		}
		seen[got]++
		switch h.holds = false; got {
		case "let in":
			*h = past{vouched: clock, ever: true, holds: true}
			login[w.who] = clock
		case "repairs":
			h.repairs, h.repaired = true, clock
		case "demoted", "lower role":
			h.ever = false
			login[w.who] = clock
		case "turned away":
			h.ever = h.ever && !ended
		}
		// What every session for correcting the settings is worth now.
		for v, h := range known {
			if !h.repairs || clock-h.repaired >= time.Hour {
				continue
			}
			o := about(v)
			goesOn := l.role(names[v.who]) == RoleAdmin && !password[v.who] && !h.holds && !o.password && !o.vouched && !o.present
			if got, err := l.RepairNeeded(l.ctx, ps[v.at].ID, ids[v.who]); err != nil || got != goesOn {
				t.Fatalf("round %d: the session of %s for correcting %d goes on: %v, %v; others: %+v", round, names[v.who], v.at, got, err, o)
			}
			if !goesOn {
				seen["repair ended"]++
			}
		}
		return got == "let in" || got == "repairs"
	}

	for i := range 150 {
		// Somebody has given back to everybody what they lost, and time has passed.
		l.exec(`UPDATE users SET role = 'admin' WHERE tenant_id = $1`, l.tenant)
		pass([]time.Duration{0, 0, 10 * time.Minute, 5 * time.Hour, 26 * time.Hour, vouchedFor + time.Hour}[rnd.IntN(6)])
		anyPassword := false
		for k := range names {
			password[k] = rnd.IntN(12) == 0
			anyPassword = anyPassword || password[k]
			l.exec(`UPDATE users SET password_hash = CASE WHEN $2 THEN 'hash' END WHERE id = $1`, ids[k], password[k])
		}

		at := rnd.IntN(2)
		p, before, changed := ps[at], ps[at], false
		if rnd.IntN(3) > 0 {
			p.RoleMap = [][]model.RoleGrant{
				{{Group: "admins", Role: "admin"}}, {{Group: "wrong", Role: "admin"}},
				{{Group: "admins", Role: "admin"}, {Group: "wrong", Role: "admin"}},
				{{Group: "admins", Role: "viewer"}, {Group: "wrong", Role: "admin"}},
			}[rnd.IntN(4)]
			p.DefaultRole = []string{"", "viewer"}[rnd.IntN(2)]
			p.AllowedDomains = [][]string{nil, {"example.invalid"}, {"other.invalid"}, {"example.invalid", "other.invalid"}}[rnd.IntN(4)]
		}
		p.Name = fmt.Sprint("Round ", i)
		p.Normalise()
		if saved, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt); errors.Is(err, ErrLastAdmin) {
			seen["not saved"]++ // which changes nothing
		} else if err != nil {
			t.Fatal(err)
		} else {
			ps[at] = saved
			if changed = saved.MayShutOutAdmins(before); changed {
				for _, h := range known {
					h.holds = false
				}
			}
		}

		// Who comes back, and what the provider says about them.
		var here []way
		people := map[way]model.SSOPerson{}
		for _, n := range rnd.Perm(len(ways))[:1+rnd.IntN(len(ways))] {
			who := person(ways[n], "admins")
			switch rnd.IntN(6) {
			case 0:
				who.Groups = []string{"sales"}
			case 1:
				who.Groups, who.GroupsErr = nil, errUnreadable
			}
			here, people[ways[n]] = append(here, ways[n]), who
		}
		in := false
		for _, w := range here {
			in = come(i, w, people[w]) || in
		}

		// Somebody else with the address of an administrator, at the provider where that one
		// is not known.
		if w := (way{0, 1}); rnd.IntN(3) == 0 {
			who := person(w, [][]string{nil, {"admins"}, {"sales"}}[rnd.IntN(3)]...)
			who.Subject = "stranger"
			role, o := l.role(names[0]), about(w)
			q := ps[w.at]
			switch r, err := l.SignInSSO(l.ctx, q, who); {
			case err == nil && (r.Repair != nil || Role(q.RoleFor(who.Groups)) != r.User.Role):
				t.Fatalf("round %d: a stranger with %v is let in as %+v", i, who.Groups, r)
			case err == nil && r.PreviousRole == RoleAdmin && !o.password && !o.vouched:
				t.Fatalf("round %d: a stranger took the role from the only administrator", i)
			case err == nil:
				seen["stranger let in"]++
			default:
				seen["stranger refused"]++
				if n, _ := l.ListIdentities(l.ctx, l.tenant); len(n[ids[0]]) != 1 || l.role(names[0]) != role {
					t.Fatalf("round %d: refused with %v, a stranger is linked all the same", i, err)
				}
			}
			l.exec(`DELETE FROM user_identities WHERE tenant_id = $1 AND subject = 'stranger'`, l.tenant)
			l.exec(`UPDATE users SET role = $2 WHERE id = $1`, ids[0], string(role))
		}

		if !in && !anyPassword {
			// Whatever it was, it does not last. Those who were demoted are given back the role.
			l.exec(`UPDATE users SET role = 'admin' WHERE tenant_id = $1`, l.tenant)
			d, what := vouchedFor+time.Hour, "later"
			if changed {
				d, what = longestSession+time.Minute, "after the night"
			}
			pass(d)
			if seen[what]++; !come(i, here[0], people[here[0]]) {
				t.Fatalf("round %d: %s does not get in after %v", i, names[here[0].who], d)
			}
		}
	}
	// Or the test does not test what it is for.
	for _, what := range []string{"let in", "repairs", "undecided", "turned away", "demoted", "repair ended",
		"stranger let in", "stranger refused", "after the night", "later"} {
		if seen[what] < 3 {
			t.Errorf("only %d times: %s", seen[what], what)
		}
	}
	t.Log(seen)
}

func (l *ssoLab) role(email string) Role {
	l.t.Helper()
	u, err := l.GetUserByEmail(l.ctx, l.tenant, email)
	if err != nil {
		l.t.Fatal(err)
	}
	return u.Role
}
