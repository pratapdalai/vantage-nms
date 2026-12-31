package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/auth"
	"github.com/pratapdalai/vantage-nms/internal/cluster"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/oidcsim"
	"github.com/pratapdalai/vantage-nms/internal/sso"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

const rootPassword = "correct horse battery"

var silent = slog.New(slog.NewTextHandler(io.Discard, nil))

// pair is two servers on one database, as an installation with a load balancer in front has
// them. They share nothing in memory. A browser goes to the address of the load balancer, and
// the test says which of the two gets the request.
type pair struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	tenant int64
	server map[string]*Server
	node   map[string]*cluster.Node
	idp    *oidcsim.Provider
	front  string // the address people use
	to     string // which server gets the next request
}

func newPair(t *testing.T, names ...string) *pair {
	t.Helper()
	dsn := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	must(err)
	name := fmt.Sprintf("api_%d", time.Now().UnixNano())
	_, err = admin.Exec(ctx, `CREATE DATABASE `+name)
	must(err)
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
		_ = admin.Close(ctx)
	})
	u, err := url.Parse(dsn)
	must(err)
	u.Path = "/" + name

	p := &pair{t: t, ctx: ctx, server: map[string]*Server{}, node: map[string]*cluster.Node{}}
	p.idp, err = oidcsim.Start("127.0.0.1:0", "vantage", "s3cret")
	must(err)
	t.Cleanup(func() { _ = p.idp.Close() })
	for i, id := range names {
		st, err := store.Open(ctx, u.String(), silent)
		must(err)
		t.Cleanup(st.Close)
		if i == 0 {
			must(st.Migrate(ctx))
			p.st = st
			p.tenant, err = st.DefaultTenantID(ctx)
			must(err)
		}
		signer, err := auth.NewSigner([]byte("the same secret on every server, of 32 bytes"))
		must(err)
		kek, err := vault.NewLocalKEK("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
		must(err)
		client, err := sso.New(sso.Config{AllowHosts: []string{"127.0.0.1"}})
		must(err)
		p.node[id], err = cluster.Join(ctx, st, cluster.Config{NodeName: id, Heartbeat: 5 * time.Second, DeadAfter: 10 * time.Minute},
			cluster.Info{Version: "1", KeyID: "k", SessionID: signer.Fingerprint(), Roles: []string{"poller"}}, silent)
		must(err)
		p.server[id] = NewServer(Deps{Store: st, Vault: vault.New(kek), Signer: signer, SSO: client, Node: p.node[id], Log: silent})
	}
	p.to = names[0]
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.server[p.to].ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	p.front = front.URL

	hash, err := auth.HashPassword(rootPassword)
	must(err)
	_, err = p.st.CreateUser(ctx, store.User{TenantID: p.tenant, Email: rootEmail, DisplayName: "Root",
		Role: store.RoleAdmin, BreakGlass: true}, hash)
	must(err)
	return p
}

// browser is somebody with cookies of their own. It follows no redirects, so that a test can
// say which server the next step goes to.
type browser struct {
	*pair
	c *http.Client
}

func (p *pair) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{p, &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

type reply struct {
	status int
	to     string // where it redirects to
	body   string
	header http.Header
}

func (b *browser) do(server, method, addr string, body any) reply {
	b.t.Helper()
	if strings.HasPrefix(addr, "/") {
		addr = b.front + addr
	}
	b.to = server
	var rd io.Reader
	if body != nil {
		j, err := json.Marshal(body)
		if err != nil {
			b.t.Fatal(err)
		}
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequest(method, addr, rd)
	if err != nil {
		b.t.Fatal(err)
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return reply{resp.StatusCode, resp.Header.Get("Location"), string(text), resp.Header}
}

func (b *browser) get(server, addr string) reply { b.t.Helper(); return b.do(server, "GET", addr, nil) }

// want fails unless a request is answered with a status.
func (b *browser) want(status int, server, method, addr string, body any) reply {
	b.t.Helper()
	r := b.do(server, method, addr, body)
	if r.status != status {
		b.t.Fatalf("%s %s on %s: HTTP %d, want %d: %s", method, addr, server, r.status, status, r.body)
	}
	return r
}

func (b *browser) password(server, email, password string) reply {
	b.t.Helper()
	return b.do(server, "POST", "/api/v1/auth/login", map[string]string{"email": email, "password": password})
}

// begin goes as far as the provider and returns the address it sends the browser back to.
func (b *browser) begin(server string) string {
	b.t.Helper()
	r := b.get(server, "/api/v1/auth/sso/work/start?return=/alerts")
	if r.status != http.StatusFound || !strings.HasPrefix(r.to, b.idp.Issuer()) {
		b.t.Fatalf("not sent to the provider: %+v", r)
	}
	r = b.get(server, r.to)
	if r.status != http.StatusFound || !strings.HasPrefix(r.to, b.front+"/api/v1/auth/sso/work/callback?") {
		b.t.Fatalf("not sent back: %+v, %v", r, b.idp.Seen())
	}
	return r.to
}

// signIn starts at one server and comes back to another, and returns where that one sends the
// browser.
func (b *browser) signIn(from, back string) string {
	b.t.Helper()
	r := b.get(back, b.begin(from))
	if r.status != http.StatusFound {
		b.t.Fatalf("HTTP %d: %s", r.status, r.body)
	}
	return r.to
}

// me is who a server takes the browser for, empty for nobody.
func (b *browser) me(server string) string {
	b.t.Helper()
	r := b.get(server, "/api/v1/auth/me")
	var u struct{ Email, Role string }
	if r.status == http.StatusUnauthorized {
		return ""
	}
	if err := json.Unmarshal([]byte(r.body), &u); err != nil || r.status != http.StatusOK {
		b.t.Fatalf("HTTP %d: %s", r.status, r.body)
	}
	return u.Email + " " + u.Role
}

func (p *pair) person(sub, email string, groups ...string) {
	if groups == nil {
		groups = []string{}
	}
	p.idp.SetPerson(map[string]any{"sub": sub, "email": email, "email_verified": true, "name": "Somebody", "groups": groups})
}

// audited returns the newest entry of an action.
func (p *pair) audited(action string) store.AuditEntry {
	p.t.Helper()
	page, err := p.st.ListAuditPage(p.ctx, p.tenant, store.AuditFilter{Actions: []string{action}, Limit: 1}, store.AuditClassification{})
	if err != nil {
		p.t.Fatal(err)
	}
	if len(page.Entries) == 0 {
		p.t.Fatalf("there is no %s in the audit log", action)
	}
	return page.Entries[0]
}

func provider(idp *oidcsim.Provider) map[string]any {
	return map[string]any{
		"key": "work", "name": "Work", "issuer": idp.Issuer(), "client_id": "vantage", "client_secret": "s3cret",
		"enabled": true, "create_accounts": true,
		"role_map": []map[string]string{{"group": "admins", "role": "admin"}, {"group": "noc", "role": "operator"}},
	}
}

// withSSO sets up single sign-on the way an administrator does, and returns their browser.
func (p *pair) withSSO() *browser {
	p.t.Helper()
	root := p.browser()
	if r := root.password("a", rootEmail, rootPassword); r.status != http.StatusOK {
		p.t.Fatalf("HTTP %d: %s", r.status, r.body)
	}
	root.want(http.StatusOK, "a", "PUT", "/api/v1/sso/settings", map[string]any{"public_url": p.front})
	root.want(http.StatusOK, "b", "POST", "/api/v1/sso/providers", provider(p.idp))
	return root
}

func TestSignInAcrossServers(t *testing.T) {
	p := newPair(t, "a", "b")
	root := p.withSSO()
	p.person("s1", "Asha@example.invalid", "noc")

	asha := p.browser()
	if to := asha.signIn("a", "b"); to != "/alerts" {
		t.Fatalf("sent to %s", to)
	}
	for _, server := range []string{"a", "b"} {
		if got := asha.me(server); got != "asha@example.invalid operator" {
			t.Fatalf("%s takes them for %q", server, got)
		}
	}
	if e := p.audited(model.AuditLogin); e.Actor != "asha@example.invalid" || e.Detail["method"] != auth.MethodSSO || e.Detail["provider"] != "Work" {
		t.Errorf("audited as %+v", e)
	}
	if e := p.audited(model.AuditUserCreate); e.Actor != "asha@example.invalid" || e.Detail["role"] != "operator" {
		t.Errorf("audited as %+v", e)
	}

	t.Run("another browser", func(t *testing.T) {
		// Somebody is sent the address that another person came back with.
		back, victim := p.browser().begin("a"), p.browser()
		if r := victim.get("b", back); r.to != "/?sso_error=expired" || victim.me("b") != "" {
			t.Fatalf("got %+v", r)
		}
	})
	t.Run("twice", func(t *testing.T) {
		b := p.browser()
		back := b.begin("a")
		if r := b.get("b", back); r.to != "/alerts" {
			t.Fatalf("got %+v", r)
		}
		if r := b.get("a", back); r.to != "/?sso_error=expired" {
			t.Fatalf("got %+v", r)
		}
	})
	t.Run("two tabs", func(t *testing.T) {
		b := p.browser()
		first, second := b.begin("a"), b.begin("b")
		for _, back := range []string{first, second} {
			if r := b.get("b", back); r.to != "/alerts" {
				t.Fatalf("got %+v", r)
			}
		}
	})
	t.Run("a server's own address", func(t *testing.T) {
		own := httptest.NewServer(p.server["b"])
		defer own.Close()
		b := p.browser()
		r := b.get("a", own.URL+"/api/v1/auth/sso/work/start?return=/alerts")
		if r.status != http.StatusFound || !strings.HasPrefix(r.to, p.front+"/api/v1/auth/sso/work/start?") {
			t.Fatalf("not sent to the public address first: %+v", r)
		}
		if r = b.get("a", r.to); !strings.HasPrefix(r.to, p.idp.Issuer()) {
			t.Fatalf("got %+v", r)
		}
		r = b.get("a", r.to)
		if r = b.get("b", r.to); r.to != "/alerts" || b.me("a") == "" {
			t.Fatalf("got %+v", r)
		}
	})
	t.Run("the provider refuses", func(t *testing.T) {
		p.idp.Behave(oidcsim.Denied)
		defer p.idp.Behave(oidcsim.Good)
		b := p.browser()
		if to := b.signIn("a", "b"); to != "/?sso_error=refused" || b.me("b") != "" {
			t.Fatalf("sent to %s", to)
		}
		if why := fmt.Sprint(p.audited(model.AuditLoginFailed).Detail["reason"]); !strings.Contains(why, "not assigned") {
			t.Errorf("audited as %q", why)
		}
	})
	t.Run("saved again", func(t *testing.T) {
		// Both servers know the provider by now. Saving it at one has both ask it anew.
		p.browser().signIn("b", "b")
		keys := p.idp.Seen()[1]
		p.browser().signIn("b", "b")
		if got := p.idp.Seen()[1]; got != keys {
			t.Fatalf("asked for the keys again without a reason: %s, then %s", keys, got)
		}
		var list struct{ Providers []model.SSOProvider }
		if err := json.Unmarshal([]byte(root.get("a", "/api/v1/sso").body), &list); err != nil || len(list.Providers) != 1 {
			t.Fatalf("%+v, %v", list, err)
		}
		same := provider(p.idp)
		delete(same, "client_secret")
		root.want(http.StatusOK, "a", "PUT", fmt.Sprintf("/api/v1/sso/providers/%d", list.Providers[0].ID), same)
		if to := p.browser().signIn("b", "b"); to != "/alerts" || p.idp.Seen()[1] == keys {
			t.Fatalf("sent to %s; the other server goes on with what it knew of the provider before", to)
		}
	})
}

func TestARefusedGroup(t *testing.T) {
	p := newPair(t, "a", "b")
	p.withSSO()

	p.person("s1", "bo@example.invalid", "sales", "hr")
	bo := p.browser()
	if to := bo.signIn("a", "b"); to != "/?sso_error=no_role" {
		t.Fatalf("sent to %s", to)
	}
	if got := bo.me("a") + bo.me("b"); got != "" {
		t.Fatalf("signed in all the same, as %s", got)
	}
	// What an administrator needs to put it right.
	e := p.audited(model.AuditLoginFailed)
	if e.Actor != "bo@example.invalid" || fmt.Sprint(e.Detail["groups"]) != "[sales hr]" || e.Detail["groups_claim"] != "groups" {
		t.Errorf("audited as %+v", e)
	}
	if n, err := p.st.CountUsers(p.ctx, p.tenant); err != nil || n != 1 {
		t.Fatalf("%d accounts, %v: a refused sign-in left one behind", n, err)
	}

	// Let in, and then taken out of the group: the session at the other server ends as well.
	p.person("s1", "bo@example.invalid", "noc")
	if to := bo.signIn("b", "a"); to != "/alerts" || bo.me("a") != "bo@example.invalid operator" {
		t.Fatalf("sent to %s", to)
	}
	p.person("s1", "bo@example.invalid", "sales")
	if to := p.browser().signIn("b", "b"); to != "/?sso_error=no_role" {
		t.Fatalf("sent to %s", to)
	}
	if got := bo.me("a"); got != "" {
		t.Fatalf("the session goes on, as %s", got)
	}
}

func TestSingleSignOnRequired(t *testing.T) {
	p := newPair(t, "a", "b")
	root := p.withSSO()
	hash, err := auth.HashPassword("another long password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.st.CreateUser(p.ctx, store.User{TenantID: p.tenant, Email: "op@example.invalid", DisplayName: "Op", Role: store.RoleOperator}, hash); err != nil {
		t.Fatal(err)
	}
	op := p.browser()
	if r := op.password("b", "op@example.invalid", "another long password"); r.status != http.StatusOK {
		t.Fatalf("HTTP %d: %s", r.status, r.body)
	}

	// Only somebody who has shown that the provider works may turn passwords off.
	on := map[string]any{"require_sso": true, "public_url": p.front}
	root.want(http.StatusConflict, "a", "PUT", "/api/v1/sso/settings", on)
	p.person("s1", "asha@example.invalid", "admins")
	asha := p.browser()
	asha.signIn("b", "a")
	asha.want(http.StatusOK, "a", "PUT", "/api/v1/sso/settings", on)
	if e := p.audited(model.AuditSSOSettings); e.Actor != "asha@example.invalid" || e.Detail["require_sso"] != true || e.Detail["was_required"] != false {
		t.Errorf("audited as %+v", e)
	}

	// It holds at the other server from the next request on.
	var m struct {
		RequireSSO bool `json:"require_sso"`
		Providers  []struct{ Key, Name string }
	}
	if err := json.Unmarshal([]byte(op.get("b", "/api/v1/auth/methods").body), &m); err != nil || !m.RequireSSO || len(m.Providers) != 1 || m.Providers[0].Key != "work" {
		t.Errorf("the sign-in page is told %+v, %v", m, err)
	}
	if got := op.me("b"); got != "" {
		t.Errorf("a session with a password goes on, as %s", got)
	}
	if r := op.password("b", "op@example.invalid", "another long password"); r.status != http.StatusUnauthorized || !strings.Contains(r.body, "identity provider") {
		t.Errorf("HTTP %d: %s", r.status, r.body)
	}
	if got := asha.me("b"); got != "asha@example.invalid admin" {
		t.Errorf("who signed in through the provider is %q", got)
	}

	// The break-glass account is what is left when the provider is not there, and it is
	// noticed that it was used.
	p.idp.Behave(oidcsim.Down)
	p.server["b"].d.SSO.Forget(p.idp.Issuer())
	if r := p.browser().get("b", "/api/v1/auth/sso/work/start"); r.to != "/?sso_error=unavailable" {
		t.Errorf("got %+v", r)
	}
	if got := root.me("b"); got != rootEmail+" admin" {
		t.Errorf("the session of the break-glass account is %q", got)
	}
	again := p.browser()
	if r := again.password("b", rootEmail, rootPassword); r.status != http.StatusOK || again.me("a") != rootEmail+" admin" {
		t.Fatalf("HTTP %d: %s", r.status, r.body)
	}
	if e := p.audited(model.AuditLoginBreakGlass); e.Actor != rootEmail {
		t.Errorf("audited as %+v", e)
	}
	p.idp.Behave(oidcsim.Good)
	p.server["b"].d.SSO.Forget(p.idp.Issuer()) // it is not asked again for some seconds

	// The provider cannot let anybody into it, and it cannot be taken away while it is needed.
	p.person("s9", rootEmail, "admins")
	if to := p.browser().signIn("a", "b"); to != "/?sso_error=taken" {
		t.Errorf("sent to %s", to)
	}
	var list struct {
		Users []struct {
			ID    int64
			Email string
		}
	}
	if err := json.Unmarshal([]byte(asha.get("b", "/api/v1/users").body), &list); err != nil {
		t.Fatal(err)
	}
	for _, u := range list.Users {
		if u.Email == rootEmail {
			asha.want(http.StatusConflict, "b", "PATCH", fmt.Sprintf("/api/v1/users/%d", u.ID), map[string]any{"break_glass": false})
			asha.want(http.StatusConflict, "a", "DELETE", fmt.Sprintf("/api/v1/users/%d", u.ID), nil)
		}
	}
	if got := again.me("a"); got != rootEmail+" admin" {
		t.Errorf("the break-glass account is %q", got)
	}
}

func TestReadyIsAboutTheServerThatIsAsked(t *testing.T) {
	p := newPair(t, "a", "b")
	b := p.browser() // not signed in: a load balancer is not
	ready := func(server string) (int, string) {
		t.Helper()
		r := b.get(server, "/api/v1/ready")
		var a struct {
			Ready  bool
			Reason string
		}
		if err := json.Unmarshal([]byte(r.body), &a); err != nil || a.Ready != (r.status == http.StatusOK) {
			t.Fatalf("HTTP %d: %s", r.status, r.body)
		}
		if r.header.Get("Cache-Control") != "no-store" {
			t.Error("an answer that something on the way may keep")
		}
		return r.status, a.Reason
	}
	for _, server := range []string{"a", "b"} {
		if status, why := ready(server); status != http.StatusOK {
			t.Fatalf("%s: HTTP %d, %s", server, status, why)
		}
	}

	p.node["a"].Drain()
	if status, why := ready("a"); status != http.StatusServiceUnavailable || why != "shutting down" {
		t.Errorf("a server that is stopping: HTTP %d, %s", status, why)
	}
	// It still answers whoever is there, which is what the time before it stops is for.
	b.want(http.StatusOK, "a", "GET", "/api/v1/auth/methods", nil)
	if status, why := ready("b"); status != http.StatusOK {
		t.Errorf("the other one: HTTP %d, %s", status, why)
	}

	// One that has not reached the database for as long as the others wait.
	n, err := cluster.Join(p.ctx, p.st, cluster.Config{NodeName: "c", Heartbeat: 200 * time.Millisecond, DeadAfter: 600 * time.Millisecond},
		cluster.Info{Version: "1"}, silent)
	if err != nil {
		t.Fatal(err)
	}
	p.server["c"] = NewServer(Deps{Store: p.st, Node: n, Log: silent})
	time.Sleep(700 * time.Millisecond) // nothing sends its heartbeats
	if status, why := ready("c"); status != http.StatusServiceUnavailable || why != "the database does not answer" {
		t.Errorf("without the database: HTTP %d, %s", status, why)
	}
}

func TestServersPage(t *testing.T) {
	p := newPair(t, "a", "b")
	root := p.browser()
	root.want(http.StatusUnauthorized, "a", "GET", "/api/v1/system/nodes", nil)
	if r := root.password("a", rootEmail, rootPassword); r.status != http.StatusOK {
		t.Fatalf("HTTP %d: %s", r.status, r.body)
	}
	type node struct {
		ID, Name   string
		Alive      bool
		This       bool
		Leads      []string
		StoppedAt  *time.Time `json:"stopped_at"`
		SeenAgoSec int        `json:"seen_ago_sec"`
		DeadAfter  int        `json:"dead_after_sec"`
	}
	type page struct {
		Nodes    []node
		Problems []cluster.Problem
	}
	read := func(server string) (page, map[string]node, string) {
		t.Helper()
		r := root.want(http.StatusOK, server, "GET", "/api/v1/system/nodes", nil)
		var pg page
		if err := json.Unmarshal([]byte(r.body), &pg); err != nil {
			t.Fatal(err)
		}
		by := map[string]node{}
		for _, n := range pg.Nodes {
			if _, twice := by[n.Name]; twice {
				t.Fatalf("%s is there twice: %s", n.Name, r.body)
			}
			by[n.Name] = n
		}
		return pg, by, r.body
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := p.st.Pool().Exec(p.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}

	if _, got, err := p.st.AcquireLease(p.ctx, cluster.LeaseAlerting, p.node["b"].ID(), time.Hour); err != nil || !got {
		t.Fatal(got, err)
	}
	// Whichever server is asked, the page is the same but for which one that is.
	for _, server := range []string{"a", "b"} {
		_, by, body := read(server)
		if len(by) != 2 || !by["a"].Alive || !by["b"].Alive || by["a"].This != (server == "a") || by["b"].This != (server == "b") {
			t.Fatalf("%s says %s", server, body)
		}
		if len(by["a"].Leads) != 0 || !slices.Equal(by["b"].Leads, []string{cluster.LeaseAlerting}) || by["a"].DeadAfter != 600 {
			t.Errorf("%s says %s", server, body)
		}
		for _, secret := range []string{"key_id", "session_id", p.server["a"].d.Signer.Fingerprint()} {
			if strings.Contains(body, secret) {
				t.Errorf("everybody who is signed in can read %s: %s", secret, body)
			}
		}
	}

	// A restart is the same server, and the run before it is not shown beside it.
	exec(`INSERT INTO cluster_nodes (id, name, roles, dead_after, started_at, last_seen_at)
	      VALUES ('a/before', 'a', '{poller}', '20 seconds', now() - interval '2 days', now() - interval '1 hour')`)
	if _, by, body := read("b"); len(by) != 2 || by["a"].ID != p.node["a"].ID() {
		t.Errorf("after a restart: %s", body)
	}

	// One that is lost is an error, and stays on the page as what it was last.
	exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '20 minutes' WHERE id = $1`, p.node["b"].ID())
	pg, by, body := read("a")
	if b := by["b"]; b.Alive || b.StoppedAt != nil || b.SeenAgoSec < 1200 {
		t.Errorf("a server that is lost: %s", body)
	}
	if !slices.ContainsFunc(pg.Problems, func(p cluster.Problem) bool { return p.Node == "b" && p.Level == "error" }) {
		t.Errorf("nothing is said about the server that is lost: %+v", pg.Problems)
	}

	// One that has been stopped is not.
	exec(`UPDATE cluster_nodes SET last_seen_at = now() WHERE id = $1`, p.node["b"].ID())
	p.node["b"].Leave()
	pg, by, body = read("a")
	if by["b"].Alive || by["b"].StoppedAt == nil || len(by["b"].Leads) != 0 {
		t.Errorf("a server that has been stopped: %s", body)
	}
	if slices.ContainsFunc(pg.Problems, func(p cluster.Problem) bool { return p.Node == "b" }) {
		t.Errorf("stopping a server is said to be a problem: %+v", pg.Problems)
	}
}
