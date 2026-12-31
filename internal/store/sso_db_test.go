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
		if r = l.signIn(p, person("s", "a@example.invalid", groups...), nil); r.User.Role != RoleAdmin || !r.KeptAdmin {
			t.Fatalf("groups %v: got %+v", groups, r)
		}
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
	want("no provider", l.SaveAuthSettings(l.ctx, l.tenant, on), ErrNoProvider)
	p := l.provider(nil)
	want("no address", l.SaveAuthSettings(l.ctx, l.tenant, model.AuthSettings{RequireSSO: true}), ErrNoPublicURL)

	off, yes, viewer := false, true, RoleViewer
	l.user("second@example.invalid", RoleAdmin, "h", false)
	if _, err := l.UpdateUser(l.ctx, l.tenant, l.admin.ID, UserUpdate{BreakGlass: &off}); err != nil {
		t.Fatal(err)
	}
	want("no break-glass", l.SaveAuthSettings(l.ctx, l.tenant, on), ErrNoBreakGlass)
	if s, _ := l.GetAuthSettings(l.ctx, l.tenant); s.RequireSSO {
		t.Fatal("a refused setting was stored")
	}
	if _, err := l.UpdateUser(l.ctx, l.tenant, l.admin.ID, UserUpdate{BreakGlass: &yes}); err != nil {
		t.Fatal(err)
	}
	want("everything there", l.SaveAuthSettings(l.ctx, l.tenant, on), nil)
	if u, err := l.GetSessionUser(l.ctx, l.tenant, l.admin.ID); err != nil || !u.RequireSSO || !u.BreakGlass {
		t.Fatalf("got %+v, %v", u, err)
	}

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

	if err := l.SaveAuthSettings(l.ctx, l.tenant, model.AuthSettings{PublicURL: "https://nms.example.invalid"}); err != nil {
		t.Fatal(err)
	}
	if err := l.SaveAuthSettings(l.ctx, l.tenant, model.AuthSettings{}); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("without an address nobody can sign in through a provider: %v", err)
	}

	// The only one left whose address no longer fits is let in all the same.
	if err := l.DeleteUser(l.ctx, l.tenant, b.ID); err != nil {
		t.Fatal(err)
	}
	limited.AllowedDomains = []string{"new.invalid"}
	r := l.signIn(limited, person("s1", "asha@example.invalid", "admins"), nil)
	if r.User.ID != a.ID || r.User.Role != RoleAdmin || !r.KeptAdmin {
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

// A mistyped group turns every administrator away. The first is no reason to turn the second
// away as well, since they cannot get in either.
func TestSSOTwoAdministratorsWithoutAGroup(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	a, b := l.twoAdmins(p)
	good := p.RoleMap
	p.RoleMap = []model.RoleGrant{{Group: "admisn", Role: "admin"}}
	p = l.save(p)

	before := l.version(a.ID)
	l.signIn(p, person("s1", "asha@example.invalid", "admins"), ErrSSONoRole)
	if l.version(a.ID) == before {
		t.Fatal("their sessions go on")
	}
	r := l.signIn(p, person("s2", "bo@example.invalid", "admins"), nil)
	if r.User.ID != b.ID || r.User.Role != RoleAdmin || !r.KeptAdmin {
		t.Fatalf("nobody can sign in any more: %+v", r)
	}
	// There is one now who can, so nothing changes for the first.
	l.signIn(p, person("s1", "asha@example.invalid", "admins"), ErrSSONoRole)
	// And that one is not let go for the sake of the other, who cannot.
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

	// With the group put right both are administrators as before.
	p.RoleMap = good
	p = l.save(p)
	if r := l.signIn(p, person("s1", "asha@example.invalid", "admins"), nil); r.User.Role != RoleAdmin || r.KeptAdmin || r.PreviousRole != "" {
		t.Fatalf("got %+v", r)
	}
	if err := l.DeleteUser(l.ctx, l.tenant, b.ID); err != nil {
		t.Fatalf("the first counts again: %v", err)
	}
}

func second[T any](_ T, err error) error { return err }

// One who can no longer sign in may be removed, whatever became of the others.
func TestSSOARefusedAdministratorCanBeRemoved(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	a, _ := l.twoAdmins(p)
	l.signIn(p, person("s1", "asha@example.invalid", "sales"), ErrSSONoRole)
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
	l.signIn(p, person("s1", "asha@renamed.invalid", "admins"), ErrSSODomain)
	r := l.signIn(p, person("s2", "bo@renamed.invalid", "admins"), nil)
	if r.User.ID != b.ID || r.User.Role != RoleAdmin || !r.KeptAdmin {
		t.Fatalf("nobody can sign in any more: %+v", r)
	}
	// Who can then put it right, for everybody.
	p.AllowedDomains = []string{"renamed.invalid"}
	p = l.save(p)
	if r := l.signIn(p, person("s1", "asha@renamed.invalid", "admins"), nil); r.KeptAdmin {
		t.Fatalf("got %+v", r)
	}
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
	l.signIn(p, person("s3", "bo@other.invalid", "admins"), ErrSSODomain)
	if err := l.DeleteUser(l.ctx, l.tenant, b.ID); err != nil {
		t.Fatal(err)
	}

	// Removed all the same, as in the database, the one who is left is let in.
	l.exec(`DELETE FROM users WHERE id = $1`, a.ID)
	if r := l.signIn(p, person("s4", "cy@other.invalid", "admins"), nil); r.User.ID != c.ID || !r.KeptAdmin {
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

// Sign-ins and settings in any order leave somebody who gets in when they try, or the next one
// does.
func TestSSOSomebodyAlwaysGetsIn(t *testing.T) {
	l := newSSOLab(t)
	p := l.provider(nil)
	l.twoAdmins(p)
	l.signIn(p, person("s3", "cy@other.invalid", "admins"), nil)
	people := []model.SSOPerson{person("s1", "asha@example.invalid", "admins"),
		person("s2", "bo@example.invalid", "admins"), person("s3", "cy@other.invalid", "admins")}
	rnd := rand.New(rand.NewPCG(1, 2))
	for i := range 60 {
		p.RoleMap = []model.RoleGrant{{Group: []string{"admins", "wrong"}[rnd.IntN(2)], Role: "admin"}}
		p.AllowedDomains = [][]string{nil, {"example.invalid"}, {"other.invalid"}}[rnd.IntN(3)]
		p.Normalise()
		saved, err := l.SaveSSOProvider(l.ctx, p, nil, l.vlt)
		if err != nil {
			t.Fatal(err)
		}
		in := false
		for _, k := range rnd.Perm(3) {
			r, err := l.SignInSSO(l.ctx, saved, people[k])
			if err != nil && !errors.Is(err, ErrSSONoRole) && !errors.Is(err, ErrSSODomain) {
				t.Fatal(err)
			}
			in = in || err == nil && r.User.Role == RoleAdmin
		}
		if !in {
			t.Fatalf("round %d: no administrator gets in with %+v and %v", i, p.RoleMap, p.AllowedDomains)
		}
	}
}
