package serverauth

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pontivehq/pontive-go/internal/seal"
	"github.com/pontivehq/pontive-go/internal/testissuer"
)

const (
	appOrigin     = "https://app.example.com"
	clientID      = "app_123"
	clientSecret  = "app-secret"
	sessionSecret = "test-secret-0123456789-abcdefghijklmnop"
)

// tokenServer plays the issuer's token endpoint: codes from the authorize
// step, refresh tokens with rotation.
type tokenServer struct {
	is *testissuer.Issuer

	mu          sync.Mutex
	challenges  map[string]string // code -> PKCE challenge
	nonces      map[string]string // code -> nonce
	refreshes   atomic.Int32
	spent       map[string]bool
	rotation    int
	accessTTL   int
	accessExtra testissuer.Claims
	// refuse answers refresh grants with this status (400 invalid_grant, 500).
	refuse    int
	refuseOrg bool
	// delay holds a refresh, so concurrent requests overlap.
	delay   time.Duration
	lastOrg string
}

func newTokenServer(t *testing.T, is *testissuer.Issuer) *tokenServer {
	ts := &tokenServer{is: is, challenges: map[string]string{}, nonces: map[string]string{}, spent: map[string]bool{}, accessTTL: 900}
	is.TokenHandler = ts.serve
	return ts
}

// set changes the server's behaviour under its lock.
func (ts *tokenServer) set(fn func(ts *tokenServer)) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	fn(ts)
}

func (ts *tokenServer) accessToken(extra testissuer.Claims) string {
	claims := testissuer.Claims{"aud": "https://api.example.com", "client_id": clientID}
	for k, v := range ts.accessExtra {
		claims[k] = v
	}
	for k, v := range extra {
		claims[k] = v
	}
	return ts.is.AccessToken("", claims)
}

func (ts *tokenServer) serve(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id, secret, ok := r.BasicAuth()
	if !ok || id != clientID || secret != clientSecret || r.Form.Get("client_id") != clientID {
		testissuer.TokenJSON(w, 401, map[string]any{"error": "invalid_client"})
		return
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	switch r.Form.Get("grant_type") {
	case "authorization_code":
		code := r.Form.Get("code")
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != ts.challenges[code] {
			testissuer.TokenJSON(w, 400, map[string]any{"error": "invalid_grant", "error_description": "PKCE"})
			return
		}
		testissuer.TokenJSON(w, 200, map[string]any{
			"access_token":  ts.accessToken(nil),
			"refresh_token": "rt_0",
			"expires_in":    ts.accessTTL,
			"id_token":      ts.is.IDToken(clientID, ts.nonces[code], nil),
			"token_type":    "Bearer",
		})
	case "refresh_token":
		ts.refreshes.Add(1)
		time.Sleep(ts.delay)
		rt := r.Form.Get("refresh_token")
		if org := r.Form.Get("organization_id"); org != "" {
			ts.lastOrg = org
			if ts.refuseOrg {
				testissuer.TokenJSON(w, 400, map[string]any{"error": "invalid_request"})
				return
			}
		}
		if ts.refuse != 0 {
			testissuer.TokenJSON(w, ts.refuse, map[string]any{"error": "invalid_grant"})
			return
		}
		if ts.spent[rt] {
			ts.is.Errorf("refresh token %s spent twice", rt)
		}
		ts.spent[rt] = true
		ts.rotation++
		extra := testissuer.Claims{"rotation": ts.rotation}
		if org := r.Form.Get("organization_id"); org != "" {
			extra["org_id"] = org
			extra["roles"] = []string{"admin"}
		}
		testissuer.TokenJSON(w, 200, map[string]any{
			"access_token":  ts.accessToken(extra),
			"refresh_token": "rt_" + string(rune('0'+ts.rotation)),
			"expires_in":    ts.accessTTL,
			"token_type":    "Bearer",
		})
	default:
		testissuer.TokenJSON(w, 400, map[string]any{"error": "unsupported_grant_type"})
	}
}

// browser keeps cookies across requests, as a browser would.
type browser struct {
	t       *testing.T
	h       http.Handler
	cookies map[string]string
	attrs   map[string]string
}

func newBrowser(t *testing.T, h http.Handler) *browser {
	return &browser{t: t, h: h, cookies: map[string]string{}, attrs: map[string]string{}}
}

func (b *browser) cookieHeader() string {
	var parts []string
	for k, v := range b.cookies {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, "; ")
}

func (b *browser) request(method, target string, header ...string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	if c := b.cookieHeader(); c != "" {
		r.Header.Set("Cookie", c)
	}
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	return r
}

func (b *browser) apply(res *http.Response) {
	for _, sc := range res.Header.Values("Set-Cookie") {
		nv, attrs, _ := strings.Cut(sc, ";")
		name, value, _ := strings.Cut(nv, "=")
		if strings.Contains(attrs, "Max-Age=0") {
			delete(b.cookies, name)
			continue
		}
		b.cookies[name] = value
		b.attrs[name] = attrs
	}
}

func (b *browser) do(r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, r)
	b.apply(rec.Result())
	return rec
}

func (b *browser) get(target string, header ...string) *httptest.ResponseRecorder {
	return b.do(b.request(http.MethodGet, target, header...))
}

type fixture struct {
	is     *testissuer.Issuer
	ts     *tokenServer
	auth   *Auth
	logs   *testissuer.LogBuffer
	b      *browser
	clock  *clock
	seen   *http.Request
	called atomic.Int32
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newFixture(t *testing.T, mutate ...func(*Config)) *fixture {
	t.Helper()
	f := &fixture{is: testissuer.New(t), logs: &testissuer.LogBuffer{}, clock: &clock{now: time.Now()}}
	f.ts = newTokenServer(t, f.is)
	cfg := Config{
		Issuer:        f.is.URL,
		ClientID:      clientID,
		ClientSecret:  clientSecret,
		SessionSecret: sessionSecret,
		BaseURL:       appOrigin,
		Logger:        slog.New(slog.NewTextHandler(f.logs, nil)),
		now:           f.clock.Now,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	auth, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.auth = auth
	var mu sync.Mutex
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.called.Add(1)
		mu.Lock()
		f.seen = r
		mu.Unlock()
		if s := SessionFrom(r.Context()); s != nil {
			_, _ = w.Write([]byte(s.User.ID))
		}
	})
	f.b = newBrowser(t, auth.Middleware(app))
	return f
}

// signIn runs the whole sign-in and returns the callback's response.
func (f *fixture) signIn(t *testing.T, login string) *httptest.ResponseRecorder {
	t.Helper()
	rec := f.b.get(login)
	if rec.Code != http.StatusFound {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	authorize, _ := url.Parse(rec.Header().Get("Location"))
	q := authorize.Query()
	if !strings.HasPrefix(authorize.String(), f.is.URL+"/oauth2/authorize") || q.Get("code_challenge_method") != "S256" ||
		q.Get("client_id") != clientID || q.Get("redirect_uri") != appOrigin+"/api/auth/callback" || q.Get("scope") != DefaultScopes {
		t.Fatalf("authorize URL: %s", authorize)
	}
	f.ts.set(func(ts *tokenServer) {
		ts.challenges["code_1"] = q.Get("code_challenge")
		ts.nonces["code_1"] = q.Get("nonce")
	})
	return f.b.get("/api/auth/callback?code=code_1&state=" + url.QueryEscape(q.Get("state")))
}

func TestSignIn(t *testing.T) {
	f := newFixture(t)
	rec := f.signIn(t, "/api/auth/login?returnTo=/dashboard?tab=1")
	if rec.Code != 302 || rec.Header().Get("Location") != appOrigin+"/dashboard?tab=1" {
		t.Fatalf("callback: %d %q %s", rec.Code, rec.Header().Get("Location"), f.logs.String())
	}
	if _, ok := f.b.cookies["pontive_session_tx"]; ok {
		t.Fatal("the transaction cookie outlived the callback")
	}
	attrs := f.b.attrs["pontive_session"]
	for _, want := range []string{"Path=/", "HttpOnly", "SameSite=Lax", "Secure", "Max-Age=604800"} {
		if !strings.Contains(attrs, want) {
			t.Fatalf("session cookie %q lacks %s", attrs, want)
		}
	}
	s := f.auth.GetSession(f.b.request(http.MethodGet, "/"))
	if s == nil || s.User.ID != "user_alice" || s.User.Email != "alice@example.com" || s.User.Name != "Alice" || s.SessionID != "sess_1" {
		t.Fatalf("session: %+v", s)
	}
	if s.AccessToken == "" || time.Until(s.ExpiresAt) < 10*time.Minute || s.Organization != nil {
		t.Fatalf("session: %+v", s)
	}
	// The browser never sees a token.
	if strings.Contains(f.b.cookies["pontive_session"], "rt_0") {
		t.Fatal("refresh token readable in the cookie")
	}

	if rec := f.b.get("/page"); rec.Body.String() != "user_alice" || f.ts.refreshes.Load() != 0 {
		t.Fatalf("middleware session: %q, refreshes %d", rec.Body.String(), f.ts.refreshes.Load())
	}
}

func TestSignInRefusals(t *testing.T) {
	f := newFixture(t)
	rec := f.b.get("/api/auth/login?returnTo=//evil.com/x")
	authorize, _ := url.Parse(rec.Header().Get("Location"))
	state := authorize.Query().Get("state")

	// No sign-in page of its own: refusals land on the SDK's error page. A
	// state no pending sign-in holds leaves them pending.
	rec = f.b.get("/api/auth/callback?code=c&state=wrong")
	if rec.Header().Get("Location") != appOrigin+"/api/auth/error?error=invalid_state" {
		t.Fatalf("wrong state: %q", rec.Header().Get("Location"))
	}
	// An answer without a state ends the browser's one pending sign-in, back
	// where it began (here the evil returnTo, made safe: /).
	rec = f.b.get("/api/auth/callback?error=access_denied")
	if rec.Header().Get("Location") != appOrigin+"/api/auth/error?error=access_denied&returnTo=%2F" {
		t.Fatalf("issuer error: %q", rec.Header().Get("Location"))
	}
	// The transaction is single use: the right state no longer works.
	rec = f.b.get("/api/auth/callback?code=c&state=" + state)
	if rec.Header().Get("Location") != appOrigin+"/api/auth/error?error=invalid_state" {
		t.Fatalf("reused transaction: %q", rec.Header().Get("Location"))
	}

	// Never another origin after sign-in.
	g := newFixture(t)
	rec = g.signIn(t, "/api/auth/login?returnTo=//evil.com/x")
	if rec.Header().Get("Location") != appOrigin+"/" {
		t.Fatalf("open redirect: %q", rec.Header().Get("Location"))
	}
	h := newFixture(t)
	rec = h.signIn(t, "/api/auth/login?next=/\\evil.com")
	if rec.Header().Get("Location") != appOrigin+"/" {
		t.Fatalf("open redirect via next: %q", rec.Header().Get("Location"))
	}

	// A code the issuer refuses (PKCE mismatch) is exchange_failed.
	k := newFixture(t)
	rec = k.b.get("/api/auth/login")
	authorize, _ = url.Parse(rec.Header().Get("Location"))
	k.ts.set(func(ts *tokenServer) { ts.challenges["code_1"] = "not-the-challenge" })
	rec = k.b.get("/api/auth/callback?code=code_1&state=" + authorize.Query().Get("state"))
	if rec.Header().Get("Location") != appOrigin+"/api/auth/error?error=exchange_failed&returnTo=%2F" {
		t.Fatalf("refused code: %q", rec.Header().Get("Location"))
	}
}

func TestLoginPassesOrganizationAndLoginHint(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Prompt = "login" })
	rec := f.b.get("/api/auth/login?organization_id=org_7&login_hint=bob@example.com")
	q, _ := url.ParseQuery(strings.SplitN(rec.Header().Get("Location"), "?", 2)[1])
	if q.Get("organization_id") != "org_7" || q.Get("login_hint") != "bob@example.com" || q.Get("prompt") != "login" {
		t.Fatalf("authorize params: %v", q)
	}
}

// Where an invitation's link lands when the app's initiate_login_uri is its
// login route: the issuer carries the token to the sign-in page, whose flow
// accepts it (pontive-spec 06 D4).
func TestLoginPassesInviteToken(t *testing.T) {
	f := newFixture(t)
	rec := f.b.get("/api/auth/login?invite_token=abc")
	q, _ := url.ParseQuery(strings.SplitN(rec.Header().Get("Location"), "?", 2)[1])
	if q.Get("invite_token") != "abc" {
		t.Fatalf("authorize params: %v", q)
	}

	for _, path := range []string{"/api/auth/login", "/api/auth/login?invite_token="} {
		rec := f.b.get(path)
		q, _ := url.ParseQuery(strings.SplitN(rec.Header().Get("Location"), "?", 2)[1])
		if q.Has("invite_token") {
			t.Fatalf("%s: authorize params carry invite_token: %v", path, q)
		}
	}
}

func TestLoginNamesTheAPIAndAsksForItsScopes(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.API = &API{Resource: "api://acme", Scopes: []string{"read", "write", "openid"}} })
	rec := f.b.get("/api/auth/login")
	q, _ := url.ParseQuery(strings.SplitN(rec.Header().Get("Location"), "?", 2)[1])
	if q.Get("resource") != "api://acme" || q.Get("scope") != DefaultScopes+" read write" {
		t.Fatalf("authorize params: %v", q)
	}

	plain := newFixture(t).b.get("/api/auth/login")
	if strings.Contains(plain.Header().Get("Location"), "resource=") {
		t.Fatalf("a sign-in naming no API sent a resource: %s", plain.Header().Get("Location"))
	}
}

func TestNewRefusesAnAPIWithNoIdentifierOrABadScope(t *testing.T) {
	base := Config{Issuer: "https://issuer.example", ClientID: clientID}
	for _, tc := range []struct {
		api  API
		want error
	}{
		{API{Resource: " "}, ErrMissingAPIResource},
		{API{Resource: "api://acme", Scopes: []string{"read write"}}, ErrInvalidAPIScope},
		{API{Resource: "api://acme", Scopes: []string{""}}, ErrInvalidAPIScope},
	} {
		c := base
		c.API = &tc.api
		if _, err := New(c); !errors.Is(err, tc.want) {
			t.Fatalf("New(%+v) = %v, want %v", tc.api, err, tc.want)
		}
	}
}

func expiringFixture(t *testing.T) *fixture {
	f := newFixture(t)
	f.ts.set(func(ts *tokenServer) { ts.accessTTL = 30 }) // inside the 60 s refresh skew from the start
	f.signIn(t, "/api/auth/login")
	return f
}

func TestRefreshSpendsTheTokenOnceForConcurrentRequests(t *testing.T) {
	f := expiringFixture(t)
	f.ts.set(func(ts *tokenServer) { ts.delay = 50 * time.Millisecond })
	cookie := f.b.cookieHeader()

	var wg sync.WaitGroup
	results := make([]*httptest.ResponseRecorder, 20)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest(http.MethodGet, "/page", nil)
			r.Header.Set("Cookie", cookie)
			rec := httptest.NewRecorder()
			f.auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if s := SessionFrom(r.Context()); s != nil && s.Claims["rotation"] == float64(1) {
					_, _ = w.Write([]byte("refreshed"))
				}
			})).ServeHTTP(rec, r)
			results[i] = rec
		}()
	}
	wg.Wait()
	if n := f.ts.refreshes.Load(); n != 1 {
		t.Fatalf("%d refreshes for 20 concurrent requests", n)
	}
	for _, rec := range results {
		if rec.Body.String() != "refreshed" || len(rec.Result().Header.Values("Set-Cookie")) == 0 {
			t.Fatalf("a request missed the refresh: %q", rec.Body.String())
		}
	}

	// A late request still holding the old cookie gets the same result.
	r := httptest.NewRequest(http.MethodGet, "/page", nil)
	r.Header.Set("Cookie", cookie)
	f.b.do(r)
	if n := f.ts.refreshes.Load(); n != 1 {
		t.Fatalf("a late request refreshed again: %d", n)
	}
}

func TestRefreshForwardsTheNewCookieAndRotates(t *testing.T) {
	f := expiringFixture(t)
	old := f.b.cookies["pontive_session"]
	rec := f.b.get("/page")
	if rec.Body.String() != "user_alice" || f.ts.refreshes.Load() != 1 {
		t.Fatalf("refresh: %q %d", rec.Body.String(), f.ts.refreshes.Load())
	}
	if f.b.cookies["pontive_session"] == old {
		t.Fatal("the session cookie did not change")
	}
	// The handler saw the refreshed cookie, not the one the browser sent.
	if !strings.Contains(f.seen.Header.Get("Cookie"), f.b.cookies["pontive_session"]) {
		t.Fatal("the refreshed Cookie header was not forwarded")
	}
	if s := SessionFrom(f.seen.Context()); s == nil || s.Claims["rotation"] != float64(1) {
		t.Fatalf("claims after a refresh: %+v", s)
	}

	// The next refresh spends the rotated token, rt_1 (the token server fails
	// the test on a token spent twice).
	f.clock.Advance(31 * time.Second)
	f.b.get("/page")
	f.ts.set(func(ts *tokenServer) {
		if ts.refreshes.Load() != 2 || !ts.spent["rt_1"] {
			t.Fatalf("second refresh: %d %v", ts.refreshes.Load(), ts.spent)
		}
	})
}

func TestRefreshRefusedSignsOut(t *testing.T) {
	f := expiringFixture(t)
	f.ts.set(func(ts *tokenServer) { ts.refuse = 400 })
	rec := f.b.get("/page")
	if rec.Body.String() != "" || len(f.b.cookies) != 0 {
		t.Fatalf("still signed in: %q %v", rec.Body.String(), f.b.cookies)
	}
	if f.seen.Header.Get("Cookie") != "" {
		t.Fatalf("handler saw %q", f.seen.Header.Get("Cookie"))
	}
}

func TestRefreshTransientFailureKeepsTheSession(t *testing.T) {
	f := expiringFixture(t)
	f.ts.set(func(ts *tokenServer) { ts.refuse = 500 })
	old := f.b.cookies["pontive_session"]
	rec := f.b.get("/page")
	if rec.Body.String() != "user_alice" || f.b.cookies["pontive_session"] != old || len(rec.Result().Header.Values("Set-Cookie")) != 0 {
		t.Fatalf("transient: %q", rec.Body.String())
	}
	f.ts.set(func(ts *tokenServer) { ts.refuse = 0 })
	f.b.get("/page")
	if f.ts.refreshes.Load() != 2 {
		t.Fatalf("no retry: %d", f.ts.refreshes.Load())
	}
}

func TestRefreshLeavesItsOwnRoutesAlone(t *testing.T) {
	f := expiringFixture(t)
	rec := f.b.get("/api/auth/logout")
	if f.ts.refreshes.Load() != 0 {
		t.Fatal("sign-out spent a refresh token first")
	}
	if rec.Code != 302 || len(f.b.cookies) != 0 {
		t.Fatalf("logout: %d %v", rec.Code, f.b.cookies)
	}
}

func TestGetSessionNeverRefreshes(t *testing.T) {
	f := expiringFixture(t)
	f.clock.Advance(31 * time.Second)
	if s := f.auth.GetSession(f.b.request(http.MethodGet, "/")); s != nil {
		t.Fatal("an expired session was returned")
	}
	if f.ts.refreshes.Load() != 0 || !strings.Contains(f.logs.String(), "Middleware") {
		t.Fatalf("refreshes %d, logs %s", f.ts.refreshes.Load(), f.logs.String())
	}
}

func TestLargeSessionsAreChunked(t *testing.T) {
	f := newFixture(t)
	f.ts.set(func(ts *tokenServer) {
		ts.accessExtra = testissuer.Claims{"padding": strings.Repeat("x", 6000)}
		ts.accessTTL = 30
	})
	f.signIn(t, "/api/auth/login")
	if _, ok := f.b.cookies["pontive_session.1"]; !ok {
		t.Fatalf("no chunks: %v", keys(f.b.cookies))
	}
	if s := f.auth.GetSession(f.b.request(http.MethodGet, "/")); s == nil || s.Claims["padding"] == nil {
		t.Fatal("a chunked session did not read back")
	}
	// It shrinks on refresh: the stale chunks are deleted.
	f.ts.set(func(ts *tokenServer) { ts.accessExtra = nil })
	f.b.get("/page")
	if _, ok := f.b.cookies["pontive_session.1"]; ok {
		t.Fatalf("stale chunk kept: %v", keys(f.b.cookies))
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestTamperedCookieIsNoSession(t *testing.T) {
	f := newFixture(t)
	f.signIn(t, "/api/auth/login")
	v := []byte(f.b.cookies["pontive_session"])
	v[len(v)-5] ^= 1
	f.b.cookies["pontive_session"] = string(v)
	if s := f.auth.GetSession(f.b.request(http.MethodGet, "/")); s != nil {
		t.Fatal("a tampered cookie read as a session")
	}
	if !strings.Contains(f.logs.String(), "could not be read") {
		t.Fatal(f.logs.String())
	}

	other := newFixture(t, func(c *Config) { c.SessionSecret = strings.Repeat("z", 32) })
	other.signIn(t, "/api/auth/login")
	f.b.cookies["pontive_session"] = other.b.cookies["pontive_session"]
	if s := f.auth.GetSession(f.b.request(http.MethodGet, "/")); s != nil {
		t.Fatal("a cookie sealed with another secret read as a session")
	}
}

// nodeSealed was sealed by @pontive/server's seal.ts (jose 6.2.12) with
// sessionSecret, exp in 2096. Its ids predate pontive-spec 50; the blob is opaque here.
const nodeSealed = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..FH51P1e0OdDQFEvz.TiUtwoXrKCRNTyLA7Msx6wHScdovqYSDnLHhBQ5fzB1WBHX26IIKPDnW0mT1Rq6IqXTds6JT-HTV1cmVnwjK9FzIuUEpfA16Q_uEwssTb-xEo0zTlWnbi5jtEYH9GoBTn79Ucn7HsVVb8oz_Cf5xL3dY8YPe003Yjoq4GLftDNCoCv6gq_BMsPakso05bvz4yBadOxe9nhTNgxmKLKjN3Gv5U_BfP2sT4ysIbiY5JhoDfn92hPOQwk3nsbBSaeUk4wKVEWQtwmvNntcjcreHTE3tN-g-2beJgD-42N2P.pysJnEGNWPlHIeamHfTplQ"

func TestReadsASessionTheTypeScriptSDKSealed(t *testing.T) {
	var stored storedSession
	if !seal.Unseal(nodeSealed, sessionSecret, &stored, time.Now()) {
		t.Fatal("@pontive/server's sealed session did not open")
	}
	if stored.User.ID != "usr_node" || !stored.User.EmailVerified || stored.RefreshToken != "rt_node" ||
		stored.ExpiresAt != 4102444800000 || stored.SessionID != "ses_node" {
		t.Fatalf("%+v", stored)
	}
	f := newFixture(t)
	f.b.cookies["pontive_session"] = nodeSealed
	if s := f.auth.GetSession(f.b.request(http.MethodGet, "/")); s == nil || s.User.Email != "node@example.com" {
		t.Fatalf("session: %+v", s)
	}
}

func TestLogoutEndsTheIssuersSession(t *testing.T) {
	f := newFixture(t)
	f.signIn(t, "/api/auth/login")
	rec := f.b.do(f.b.request(http.MethodPost, "/api/auth/logout"))
	loc, _ := url.Parse(rec.Header().Get("Location"))
	q := loc.Query()
	if !strings.HasPrefix(loc.String(), f.is.URL+"/oauth2/logout") || q.Get("logout_hint") != "sess_1" ||
		q.Get("post_logout_redirect_uri") != appOrigin+"/" || q.Get("client_id") != clientID {
		// The home page by default: an app needs no page of its own for it.
		t.Fatalf("logout: %s", loc)
	}
	if len(f.b.cookies) != 0 {
		t.Fatalf("cookies left: %v", f.b.cookies)
	}
}

func TestLogoutLandsWhereAfterSignOutPathSays(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.AfterSignOutPath = "/goodbye" })
	f.signIn(t, "/api/auth/login")
	rec := f.b.do(f.b.request(http.MethodPost, "/api/auth/logout"))
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if got := loc.Query().Get("post_logout_redirect_uri"); got != appOrigin+"/goodbye" {
		t.Fatalf("post_logout_redirect_uri: %s", got)
	}
}

func TestClaimsOfANonJWTAccessToken(t *testing.T) {
	stored := &storedSession{AccessToken: "opaque", ExpiresAt: time.Now().Add(time.Hour).UnixMilli()}
	if s := publicSession(stored); len(s.Claims) != 0 || s.Organization != nil {
		t.Fatalf("%+v", s)
	}
}

func TestSwitchOrganization(t *testing.T) {
	f := newFixture(t)
	f.signIn(t, "/api/auth/login")
	path := f.auth.SwitchOrganizationPath("org_9", "/settings")
	if path != "/api/auth/switch-organization?organization_id=org_9&returnTo=%2Fsettings" {
		t.Fatal(path)
	}
	rec := f.b.get(path)
	var lastOrg string
	f.ts.set(func(ts *tokenServer) { lastOrg = ts.lastOrg })
	if rec.Header().Get("Location") != appOrigin+"/settings" || lastOrg != "org_9" {
		t.Fatalf("switch: %q %s", rec.Header().Get("Location"), lastOrg)
	}
	s := f.auth.GetSession(f.b.request(http.MethodGet, "/"))
	if s.Organization == nil || s.Organization.ID != "org_9" || s.Organization.Roles[0] != "admin" {
		t.Fatalf("organization: %+v", s.Organization)
	}

	old := f.b.cookies["pontive_session"]
	f.ts.set(func(ts *tokenServer) { ts.refuseOrg = true })
	rec = f.b.get(f.auth.SwitchOrganizationPath("org_x", "https://evil.com/"))
	if rec.Header().Get("Location") != appOrigin+"/?organization_error=not_a_member" || f.b.cookies["pontive_session"] != old {
		t.Fatalf("refused switch: %q", rec.Header().Get("Location"))
	}
	rec = f.b.get("/api/auth/switch-organization")
	if rec.Header().Get("Location") != appOrigin+"/?organization_error=invalid_request" {
		t.Fatalf("no organization: %q", rec.Header().Get("Location"))
	}
}

func TestSignInErrorPage(t *testing.T) {
	f := newFixture(t)
	rec := f.b.get("/api/auth/login?returnTo=/projects")
	authorize, _ := url.Parse(rec.Header().Get("Location"))
	state := authorize.Query().Get("state")

	description := "scope not allowed: offline_access <b>x</b>"
	rec = f.b.get("/api/auth/callback?error=invalid_scope&error_description=" + url.QueryEscape(description) + "&state=" + state)
	if rec.Header().Get("Location") != appOrigin+"/api/auth/error?error=invalid_scope&returnTo=%2Fprojects" {
		t.Fatalf("issuer error: %q", rec.Header().Get("Location"))
	}
	if !strings.Contains(f.logs.String(), "offline_access") {
		t.Fatalf("the description is not logged: %s", f.logs.String())
	}

	page := f.b.get("/api/auth/error?error=invalid_scope&returnTo=%2Fprojects")
	body := page.Body.String()
	if page.Code != http.StatusBadRequest || page.Header().Get("Content-Type") != "text/html; charset=utf-8" ||
		!strings.Contains(page.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("page: %d %v", page.Code, page.Header())
	}
	for _, want := range []string{
		"This app can't sign you in right now. Contact support.",
		"Error code: invalid_scope",
		`href="` + appOrigin + `/api/auth/login?returnTo=%2Fprojects"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("page lacks %q: %s", want, body)
		}
	}
	if strings.Contains(body, "offline_access") {
		t.Fatalf("page echoes the description: %s", body)
	}

	text := func(query string) string { return f.b.get("/api/auth/error?" + query).Body.String() }
	for query, want := range map[string]string{
		"error=access_denied":           "Access wasn't granted.",
		"error=invalid_state":           "The sign-in expired or was started in another tab. Try again.",
		"error=temporarily_unavailable": "Try again in a few minutes.",
	} {
		if !strings.Contains(text(query), want) {
			t.Fatalf("%s: lacks %q", query, want)
		}
	}
	forged := text("error=" + url.QueryEscape("<script>alert(1)</script>") + "&returnTo=" + url.QueryEscape("//evil.example"))
	if !strings.Contains(forged, "Error code: unknown") || strings.Contains(forged, "<script>") || strings.Contains(forged, "evil.example") {
		t.Fatalf("forged: %s", forged)
	}

	// An app that names its sign-in page gets its failures there.
	own := newFixture(t, func(c *Config) { c.SignInPath = "/sign-in" })
	rec = own.b.get("/api/auth/callback?error=access_denied")
	if rec.Header().Get("Location") != appOrigin+"/sign-in?error=access_denied" {
		t.Fatalf("own page: %q", rec.Header().Get("Location"))
	}
	// Switching organization signed out: the sign-in route here, the page there.
	rec = f.b.get("/api/auth/switch-organization?organization_id=org_1&returnTo=/projects")
	if rec.Header().Get("Location") != appOrigin+"/api/auth/login?returnTo=%2Fprojects" {
		t.Fatalf("switch, no page: %q", rec.Header().Get("Location"))
	}
	rec = own.b.get("/api/auth/switch-organization?organization_id=org_1")
	if rec.Header().Get("Location") != appOrigin+"/sign-in" {
		t.Fatalf("switch, own page: %q", rec.Header().Get("Location"))
	}
}

func TestRequireSession(t *testing.T) {
	f := newFixture(t)
	h := f.auth.Middleware(f.auth.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secret"))
	})))
	b := newBrowser(t, h)
	rec := b.get("/reports?y=2026", "Sec-Fetch-Mode", "navigate")
	if rec.Code != 302 || rec.Header().Get("Location") != "/api/auth/login?returnTo=%2Freports%3Fy%3D2026" {
		t.Fatalf("navigation: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := b.get("/reports", "Sec-Fetch-Mode", "cors"); rec.Code != 401 ||
		strings.TrimSpace(rec.Body.String()) != `{"error":"unauthenticated","message":"Sign in to continue."}` {
		t.Fatalf("fetch: %d %s", rec.Code, rec.Body.String())
	}
	f.signIn(t, "/api/auth/login")
	b.cookies = f.b.cookies
	if rec := b.get("/reports"); rec.Body.String() != "secret" {
		t.Fatalf("signed in: %d", rec.Code)
	}
}

func TestBuilderPreviewCookies(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.BaseURL = "https://my-app.lovable.app"; c.PreviewCallback = ModeNever })
	rec := f.b.get("/api/auth/login")
	if sc := rec.Header().Get("Set-Cookie"); !strings.Contains(sc, "SameSite=None") || !strings.Contains(sc, "Secure") {
		t.Fatalf("preview host: %q", sc)
	}
	lax := newFixture(t, func(c *Config) {
		c.BaseURL = "https://my-app.lovable.app"
		c.PreviewCallback = ModeNever
		c.IframeSafe = ModeNever
	})
	if sc := lax.b.get("/api/auth/login").Header().Get("Set-Cookie"); !strings.Contains(sc, "SameSite=Lax") {
		t.Fatalf("IframeSafe never: %q", sc)
	}
	always := newFixture(t, func(c *Config) { c.IframeSafe = ModeAlways })
	if sc := always.b.get("/api/auth/login").Header().Get("Set-Cookie"); !strings.Contains(sc, "SameSite=None; Max-Age=600; Secure") {
		t.Fatalf("IframeSafe always: %q", sc)
	}
}

func TestPopupSignInHandsBackToTheOpener(t *testing.T) {
	f := newFixture(t)
	rec := f.signIn(t, "/api/auth/login?popup=1&returnTo=/a%3C/script%3E")
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "pontive:popup-complete") || !strings.Contains(body, `"origin":"https://app.example.com"`) {
		t.Fatalf("popup: %d %s", rec.Code, body)
	}
	if strings.Contains(body, "</script>\"") || strings.Count(body, "</script>") != 2 {
		t.Fatalf("an embedded value ended the script: %s", body)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatal(rec.Header())
	}
	if _, ok := f.b.cookies["pontive_session"]; !ok {
		t.Fatal("the popup's response did not set the session")
	}
}

func TestPreviewCallback(t *testing.T) {
	origin := "https://abc123.lovableproject.com"
	f := newFixture(t, func(c *Config) { c.BaseURL = origin })

	rec := f.b.get("/api/auth/login?returnTo=/x")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "popup=1") || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "nonce-") {
		t.Fatalf("start page: %d %s", rec.Code, rec.Body.String())
	}

	rec = f.b.get("/api/auth/login?popup=1&returnTo=/x")
	authorize, _ := url.Parse(rec.Header().Get("Location"))
	q := authorize.Query()
	want := f.is.URL + "/oauth2/preview-callback?origin=" + url.QueryEscape(origin)
	if q.Get("redirect_uri") != want {
		t.Fatalf("redirect_uri %q", q.Get("redirect_uri"))
	}
	f.ts.set(func(ts *tokenServer) {
		ts.challenges["code_1"] = q.Get("code_challenge")
		ts.nonces["code_1"] = q.Get("nonce")
	})

	// A forwarded response naming another issuer is refused.
	bad := f.b.get("/api/auth/callback?code=code_1&iss=https://evil.example&state=" + url.QueryEscape(q.Get("state")))
	if bad.Header().Get("Location") != origin+"/api/auth/error?error=invalid_issuer&returnTo=%2Fx" {
		t.Fatalf("other issuer: %q", bad.Header().Get("Location"))
	}

	rec = f.b.get("/api/auth/login?popup=1&returnTo=/x")
	authorize, _ = url.Parse(rec.Header().Get("Location"))
	q = authorize.Query()
	f.ts.set(func(ts *tokenServer) {
		ts.challenges["code_1"] = q.Get("code_challenge")
		ts.nonces["code_1"] = q.Get("nonce")
	})
	rec = f.b.get("/api/auth/callback?code=code_1&iss=" + url.QueryEscape(f.is.URL) + "&state=" + url.QueryEscape(q.Get("state")))
	// The opener's own request: a redirect, not the popup page.
	if rec.Code != 302 || rec.Header().Get("Location") != origin+"/x" {
		t.Fatalf("preview callback: %d %q %s", rec.Code, rec.Header().Get("Location"), f.logs.String())
	}

	never := newFixture(t, func(c *Config) { c.BaseURL = origin; c.PreviewCallback = ModeNever })
	rec = never.b.get("/api/auth/login")
	authorize, _ = url.Parse(rec.Header().Get("Location"))
	if authorize.Query().Get("redirect_uri") != origin+"/api/auth/callback" {
		t.Fatal(authorize)
	}
}

func TestBuilderPreviewPreset(t *testing.T) {
	for origin, want := range map[string]string{
		"https://abc.lovableproject.com":      "lovable",
		"https://x.y.replit.dev":              "replit",
		"https://abc.lovableproject.com:8443": "",
		"http://abc.lovableproject.com":       "",
		"https://a.b.lovableproject.com":      "",
		"https://app.acme.com":                "",
		"https://my-app.vercel.app":           "vercel",
	} {
		if got := builderPreviewPreset(origin); got != want {
			t.Errorf("%s: %q, want %q", origin, got, want)
		}
	}
}

func TestConfig(t *testing.T) {
	t.Setenv("PONTIVE_ISSUER", "https://env.auth.example.com/")
	t.Setenv("PONTIVE_CLIENT_ID", "app_env")
	t.Setenv("PONTIVE_CLIENT_SECRET", "env-secret")
	t.Setenv("PONTIVE_SESSION_SECRET", strings.Repeat("e", 32))

	a, err := New(Config{ClientID: "app_code"})
	if err != nil {
		t.Fatal(err)
	}
	if a.cfg.issuer != "https://env.auth.example.com" || a.cfg.clientID != "app_code" || a.cfg.mode != modeServer {
		t.Fatalf("%+v", a.cfg)
	}

	t.Setenv("PONTIVE_SESSION_SECRET", "short")
	if _, err := New(Config{}); !errors.Is(err, ErrSessionSecretTooShort) {
		t.Fatal(err)
	}
	t.Setenv("PONTIVE_SESSION_SECRET", " ")
	if _, err := New(Config{}); !errors.Is(err, ErrMissingSessionSecret) {
		t.Fatal(err)
	}
	t.Setenv("PONTIVE_ISSUER", "")
	if _, err := New(Config{}); !errors.Is(err, ErrMissingIssuer) {
		t.Fatal(err)
	}
	t.Setenv("PONTIVE_CLIENT_SECRET", "")
	b, err := New(Config{Issuer: "https://x.example.com"})
	if err != nil || b.cfg.mode != modeBrowser {
		t.Fatalf("browser mode: %v", err)
	}
	if _, err := New(Config{Issuer: "https://x.example.com", BaseURL: "not a url"}); !errors.Is(err, ErrInvalidBaseURL) {
		t.Fatal(err)
	}
}
