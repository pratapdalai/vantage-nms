package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/auth"
	"github.com/pratapdalai/vantage-nms/internal/clientip"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/oidcsim"
	"github.com/pratapdalai/vantage-nms/internal/sso"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

const (
	rootEmail = "root@example.invalid"
	rootPass  = "the-right-password-1"
	theProxy  = "10.0.0.2:4000"
	direct    = "192.0.2.7:4000"
)

// signInLab is two servers on a database of their own, with one administrator.
type signInLab struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	tenant int64
	root   store.User
	a, b   *Server
	log    *bytes.Buffer
}

func newSignInLab(t *testing.T) *signInLab {
	t.Helper()
	dsn := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	l := &signInLab{t: t, ctx: context.Background(), log: &bytes.Buffer{}}
	name := fmt.Sprintf("api_%d", time.Now().UnixNano())
	admin := func(sql string) {
		c, err := pgx.Connect(l.ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close(l.ctx) }()
		if _, err := c.Exec(l.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	admin(`CREATE DATABASE ` + name)
	t.Cleanup(func() { admin(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`) })
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name

	kek, err := vault.NewLocalKEK(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auth.NewSigner([]byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	proxies, err := clientip.Parse([]string{"10.0.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := sso.New(sso.Config{AllowHosts: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	server := func(log io.Writer) *Server {
		st, err := store.Open(l.ctx, u.String(), slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(st.Close)
		if err := st.Migrate(l.ctx); err != nil {
			t.Fatal(err)
		}
		return NewServer(Deps{Store: st, Vault: vault.New(kek), Signer: signer, SSO: client, TrustedProxies: proxies,
			Log: slog.New(slog.NewTextHandler(log, nil))})
	}
	l.a, l.b = server(l.log), server(io.Discard)
	l.st = l.a.d.Store
	if l.tenant, err = l.st.DefaultTenantID(l.ctx); err != nil {
		t.Fatal(err)
	}
	l.root = l.user(rootEmail, rootPass, store.RoleAdmin)
	return l
}

func (l *signInLab) user(email, password string, role store.Role) store.User {
	l.t.Helper()
	hash := ""
	if password != "" {
		var err error
		if hash, err = auth.HashPassword(password); err != nil {
			l.t.Fatal(err)
		}
	}
	u, err := l.st.CreateUser(l.ctx, store.User{TenantID: l.tenant, Email: email, DisplayName: email, Role: role, BreakGlass: role == store.RoleAdmin}, hash)
	if err != nil {
		l.t.Fatal(err)
	}
	return u
}

func (l *signInLab) exec(sql string, args ...any) {
	l.t.Helper()
	if _, err := l.st.Pool().Exec(l.ctx, sql, args...); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
}

func (l *signInLab) text(sql string, args ...any) (s string) {
	l.t.Helper()
	if err := l.st.Pool().QueryRow(l.ctx, sql, args...).Scan(&s); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
	return s
}

// hold makes every wait an hour longer, so that none ends while a slow computer is still busy.
func (l *signInLab) hold() {
	l.t.Helper()
	l.exec(`UPDATE sign_in_limits SET blocked_until = blocked_until + interval '1 hour'`)
}

// lastFrom is the address in the newest audit entry.
func (l *signInLab) lastFrom() string {
	l.t.Helper()
	return l.text(`SELECT COALESCE(host(source_ip), 'none') FROM audit_log ORDER BY id DESC LIMIT 1`)
}

type call struct {
	method, path, from, host string
	body                     any
	header                   map[string]string
	cookies                  []*http.Cookie
}

func do(s *Server, c call) *http.Response {
	var body bytes.Buffer
	if c.body != nil {
		_ = json.NewEncoder(&body).Encode(c.body)
	}
	if c.method == "" {
		c.method = http.MethodPost
	}
	r := httptest.NewRequest(c.method, "/api/v1"+c.path, &body)
	r.RemoteAddr = c.from
	if c.host != "" {
		r.Host = c.host
	}
	for k, v := range c.header {
		r.Header.Set(k, v)
	}
	for _, k := range c.cookies {
		r.AddCookie(k)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w.Result()
}

func login(s *Server, from, email, password string, header map[string]string) *http.Response {
	return do(s, call{path: "/auth/login", from: from, header: header, body: map[string]string{"email": email, "password": password}})
}

func (l *signInLab) want(what string, r *http.Response, status int) string {
	l.t.Helper()
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != status {
		l.t.Fatalf("%s: HTTP %d, want %d: %s", what, r.StatusCode, status, b)
	}
	return string(b)
}

// kept are the cookies that a browser has after an answer.
func kept(r *http.Response) (out []*http.Cookie) {
	for _, c := range r.Cookies() {
		if c.MaxAge >= 0 {
			out = append(out, c)
		}
	}
	return out
}

func TestTheAddressInTheAuditLog(t *testing.T) {
	l := newSignInLab(t)
	for name, c := range map[string]struct {
		from   string
		header map[string]string
		want   string
	}{
		"direct":                {direct, nil, "192.0.2.7"},
		"forged":                {direct, map[string]string{"X-Real-IP": "10.0.0.5", "X-Forwarded-For": "10.0.0.5", "True-Client-IP": "10.0.0.5"}, "192.0.2.7"},
		"IPv6":                  {"[2001:db8::5]:4000", nil, "2001:db8::5"},
		"through the proxy":     {theProxy, map[string]string{"X-Forwarded-For": "192.0.2.9"}, "192.0.2.9"},
		"forged and appended":   {theProxy, map[string]string{"X-Forwarded-For": "10.0.0.5, 192.0.2.9", "X-Real-IP": "10.0.0.5"}, "192.0.2.9"},
		"IPv6 through the same": {theProxy, map[string]string{"X-Forwarded-For": "2001:db8::6"}, "2001:db8::6"},
	} {
		l.want(name, login(l.a, c.from, name, "wrong", c.header), http.StatusUnauthorized)
		if got := l.lastFrom(); got != c.want {
			t.Errorf("%s: recorded as from %s, want %s", name, got, c.want)
		}
	}
	if n := strings.Count(l.log.String(), "only a proxy should send"); n != 1 {
		t.Errorf("the log says %d times that somebody who is not a proxy sent the header, want once", n)
	}
	if !strings.Contains(l.log.String(), "client=192.0.2.9") {
		t.Error("the access log does not have the address")
	}
	// Once for each sender, and not without end.
	for i := range 30 {
		do(l.a, call{method: http.MethodGet, path: "/health", from: fmt.Sprintf("192.0.2.%d:1", 100+i), header: map[string]string{"X-Forwarded-For": "1.1.1.1"}})
	}
	if n := strings.Count(l.log.String(), "only a proxy should send"); n != maxStrangers {
		t.Errorf("the log says it %d times, want no more than %d", n, maxStrangers)
	}
}

func TestSignInLimits(t *testing.T) {
	l := newSignInLab(t)
	disabled := true
	l.user("nopassword@example.invalid", "", store.RoleViewer)
	off := l.user("off@example.invalid", rootPass, store.RoleViewer)
	if _, err := l.st.UpdateUser(l.ctx, l.tenant, off.ID, store.UserUpdate{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}

	// Two servers, and the count is one.
	answers := map[string]string{}
	for _, email := range []string{rootEmail, "nobody@example.invalid", "nopassword@example.invalid", "off@example.invalid"} {
		password := "wrong"
		if email == "off@example.invalid" {
			password = rootPass
		}
		seen := ""
		var last *http.Response
		for i := range 12 {
			s := l.a
			if i%2 == 1 {
				s = l.b
			}
			if i == 10 {
				l.hold()
			}
			last = login(s, direct, email, password, nil)
			seen += strconv.Itoa(last.StatusCode) + " "
		}
		b, _ := io.ReadAll(last.Body)
		if s, err := strconv.Atoi(last.Header.Get("Retry-After")); err != nil || s < 3000 || s > 3605 {
			t.Errorf("%s: Retry-After is %q", email, last.Header.Get("Retry-After"))
		}
		if !strings.Contains(string(b), "Try again in 6") {
			t.Errorf("%s: the message is %s", email, b)
		}
		answers[email] = seen
	}
	want := strings.Repeat("401 ", 10) + "429 429 "
	for email, got := range answers {
		if got != want {
			t.Errorf("%s: got %s, want %s: the difference tells which accounts there are", email, got, want)
		}
	}

	// The right password does not help before the time, and another address is not affected.
	l.want("too early", login(l.a, direct, rootEmail, rootPass, nil), http.StatusTooManyRequests)
	l.want("from elsewhere", login(l.a, "192.0.2.8:1", rootEmail, rootPass, nil), http.StatusOK)
	l.exec(`UPDATE sign_in_limits SET blocked_until = now()`)
	l.want("in time", login(l.b, direct, strings.ToUpper(rootEmail), rootPass, nil), http.StatusOK)
	if got := l.text(`SELECT detail->>'failed_before' FROM audit_log WHERE action = $1 ORDER BY id DESC LIMIT 1`, model.AuditLogin); got != "10" {
		t.Errorf("the entry says that %s tries failed before, want 10", got)
	}
	l.want("again", login(l.a, direct, rootEmail, "wrong", nil), http.StatusUnauthorized)
}

func TestGuessesSentAtOnce(t *testing.T) {
	l := newSignInLab(t)
	began := time.Now()
	var mu sync.Mutex
	got := map[int]int{}
	var all sync.WaitGroup
	for i := range 40 {
		s := l.a
		if i%2 == 1 {
			s = l.b
		}
		all.Go(func() {
			r := login(s, direct, rootEmail, fmt.Sprint("guess", i), nil)
			mu.Lock()
			defer mu.Unlock()
			got[r.StatusCode]++
		})
	}
	all.Wait()
	// Another wait can have ended meanwhile. On a slow computer most are told that it is busy,
	// and none of those was looked at; that ten do get through is tested in the store.
	most := 10 + int(time.Since(began)/(5*time.Second))
	if got[401] > most || got[200] > 0 {
		t.Errorf("got %v, want no more than %d passwords looked at", got, most)
	}
}

func TestPasswordChangeCountsAsWell(t *testing.T) {
	l := newSignInLab(t)
	in := kept(login(l.a, direct, rootEmail, rootPass, nil))
	change := func(current, new string) *http.Response {
		return do(l.a, call{path: "/auth/password", from: direct, cookies: in, body: map[string]string{"current_password": current, "new_password": new}})
	}
	for range 10 {
		l.want("a wrong one", change("wrong", "another-password-2"), http.StatusForbidden)
	}
	if got := l.text(`SELECT detail->>'while' FROM audit_log WHERE action = $1 LIMIT 1`, model.AuditLoginFailed); got != "changing the password" {
		t.Errorf("recorded as %q", got)
	}
	l.hold()
	l.want("too early", change(rootPass, "another-password-2"), http.StatusTooManyRequests)
	l.want("signing in as well", login(l.a, direct, rootEmail, rootPass, nil), http.StatusTooManyRequests)

	// An administrator who sets a new password ends the wait.
	other := l.user("second@example.invalid", rootPass, store.RoleAdmin)
	by := kept(login(l.a, "192.0.2.50:1", other.Email, rootPass, nil))
	l.want("reset", do(l.a, call{path: "/users/" + strconv.FormatInt(l.root.ID, 10) + "/password", from: direct, cookies: by,
		body: map[string]string{"new_password": "set-by-somebody-3"}}), http.StatusOK)
	in = kept(login(l.a, direct, rootEmail, "set-by-somebody-3", nil))
	if len(in) != 1 {
		t.Fatal("cannot sign in with the new password")
	}
	r := change("set-by-somebody-3", "another-password-2")
	l.want("the right one", r, http.StatusOK)
	l.want("the new session", do(l.a, call{method: http.MethodGet, path: "/auth/me", from: direct, cookies: kept(r)}), http.StatusOK)
}

func TestSessionCookies(t *testing.T) {
	l := newSignInLab(t)
	l.exec(`INSERT INTO auth_settings (tenant_id, public_url) VALUES ($1, 'https://nms.example.invalid')
		ON CONFLICT (tenant_id) DO UPDATE SET public_url = EXCLUDED.public_url`, l.tenant)
	https := map[string]string{"X-Forwarded-Proto": "https"}
	for name, c := range map[string]struct {
		from, host string
		header     map[string]string
		secure     bool
	}{
		"the public address":                       {direct, "nms.example.invalid", nil, true},
		"written differently":                      {direct, "NMS.example.invalid:443", nil, true},
		"another port of it":                       {direct, "nms.example.invalid:8080", nil, false},
		"the server itself":                        {direct, "192.0.2.1:8080", nil, false},
		"localhost":                                {direct, "localhost:8080", nil, false},
		"another name, and the proxy says HTTPS":   {theProxy, "backend:8080", https, true},
		"another name, and somebody else does":     {direct, "backend:8080", https, false},
		"the proxy says nothing, at that address":  {theProxy, "nms.example.invalid", nil, true},
		"the proxy says nothing, at another place": {theProxy, "backend:8080", nil, false},
	} {
		r := do(l.a, call{path: "/auth/login", from: c.from, host: c.host, header: c.header, body: map[string]string{"email": rootEmail, "password": rootPass}})
		l.want(name, r, http.StatusOK)
		in := kept(r)
		if len(in) != 1 || in[0].Secure != c.secure || !in[0].HttpOnly || in[0].Path != "/" ||
			strings.HasPrefix(in[0].Name, "__Host-") != c.secure {
			t.Errorf("%s: got %v, want secure=%v", name, in, c.secure)
			continue
		}
		at := call{method: http.MethodGet, path: "/auth/me", from: c.from, host: c.host, header: c.header, cookies: in}
		l.want(name+", and then", do(l.a, at), http.StatusOK)
		at.method, at.path = http.MethodPost, "/auth/logout"
		out := do(l.a, at)
		l.want(name+", signing out", out, http.StatusOK)
		if len(kept(out)) != 0 || len(out.Cookies()) != 2 {
			t.Errorf("%s: after signing out, got %v", name, out.Cookies())
		}
	}
	if got := l.text(`SELECT actor || ' ' || host(source_ip) FROM audit_log WHERE action = $1 LIMIT 1`, model.AuditLogout); !strings.HasPrefix(got, rootEmail+" ") {
		t.Errorf("signing out was recorded as %q", got)
	}
	l.want("nobody", do(l.a, call{path: "/auth/logout", from: direct}), http.StatusUnauthorized)
	if n := l.text(`SELECT count(*)::text FROM audit_log WHERE action = $1`, model.AuditLogout); n != "9" {
		t.Errorf("%s entries for signing out, want 9", n)
	}
}

// Begun on one server and finished on the other.
func TestSingleSignOnBehindAProxy(t *testing.T) {
	l := newSignInLab(t)
	idp, err := oidcsim.Start("127.0.0.1:0", "vantage", "client-secret")
	if err != nil {
		t.Fatal(err)
	}
	defer idp.Close()
	secret := "client-secret"
	p := model.SSOProvider{TenantID: l.tenant, Key: "work", Name: "Work", Issuer: idp.Issuer(), ClientID: "vantage",
		Enabled: true, CreateAccounts: true, DefaultRole: "viewer"}
	p.Normalise()
	if _, err := l.st.SaveSSOProvider(l.ctx, p, &secret, l.a.d.Vault); err != nil {
		t.Fatal(err)
	}
	if err := l.st.SaveAuthSettings(l.ctx, l.tenant, model.AuthSettings{PublicURL: "https://nms.example.invalid"}); err != nil {
		t.Fatal(err)
	}
	// The proxy does not say that it is HTTPS.
	through := map[string]string{"X-Forwarded-For": "192.0.2.9"}
	at := call{method: http.MethodGet, from: theProxy, host: "nms.example.invalid", header: through}
	flow := func(s *Server) (string, []*http.Cookie) {
		at.path, at.cookies = "/auth/sso/work/start?return=/alerts", nil
		// Over plain HTTP a browser would not keep the cookie, so it is sent to the address
		// that is known to be HTTPS. Once: this may be that already.
		r := do(s, at)
		l.want("start", r, http.StatusFound)
		again, ok := strings.CutPrefix(r.Header.Get("Location"), "https://nms.example.invalid/api/v1")
		if !ok || len(r.Cookies()) != 0 {
			t.Fatalf("sent to %q with %v", r.Header.Get("Location"), r.Cookies())
		}
		at.path = again
		r = do(s, at)
		l.want("start again", r, http.StatusFound)
		in := kept(r)
		if len(in) != 1 || !in[0].Secure {
			t.Fatalf("the cookie for the sign-in is %v", in)
		}
		noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		back, err := noFollow.Get(r.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = back.Body.Close() }()
		u, err := url.Parse(back.Header.Get("Location"))
		if err != nil || u.Host != "nms.example.invalid" {
			t.Fatalf("the provider sends people to %q", back.Header.Get("Location"))
		}
		return strings.TrimPrefix(u.RequestURI(), "/api/v1"), in
	}
	path, cookies := flow(l.a)
	at.path, at.cookies = path, cookies
	r := do(l.b, at)
	l.want("callback", r, http.StatusFound)
	if to := r.Header.Get("Location"); to != "/alerts" {
		t.Fatalf("sent on to %q", to)
	}
	in := kept(r)
	if len(in) != 1 || in[0].Name != secureSessionCookie || !in[0].Secure {
		t.Fatalf("the session is %v", in)
	}
	at.path, at.cookies = "/auth/me", in
	l.want("signed in", do(l.a, at), http.StatusOK)
	if got := l.lastFrom(); got != "192.0.2.9" {
		t.Errorf("recorded as from %s", got)
	}

	// Somebody who is turned away, over and over with the same cookie.
	path, cookies = flow(l.a)
	u, err := url.Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	at.path = "/auth/sso/work/callback?error=access_denied&state=" + url.QueryEscape(u.Query().Get("state"))
	at.cookies = cookies
	for range 130 {
		l.want("refused", do(l.b, at), http.StatusFound)
	}
	if n := l.text(`SELECT count(*)::text FROM audit_log WHERE action = $1`, model.AuditLoginFailed); len(n) != 3 || n > "110" {
		t.Errorf("%s entries, want 100", n)
	}
}

func TestInWords(t *testing.T) {
	for d, want := range map[time.Duration]string{
		time.Second: "1 second", 40 * time.Second: "40 seconds", 90 * time.Second: "90 seconds",
		91 * time.Second: "2 minutes", 15 * time.Minute: "15 minutes",
	} {
		if got := inWords(d); got != want {
			t.Errorf("%s: got %q, want %q", d, got, want)
		}
	}
}
