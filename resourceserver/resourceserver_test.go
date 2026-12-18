package resourceserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/internal/testissuer"
)

const resource = "https://api.acme.com/mcp"

func newRS(t *testing.T, is *testissuer.Issuer, mutate ...func(*Config)) (*ResourceServer, *testissuer.LogBuffer) {
	t.Helper()
	logs := &testissuer.LogBuffer{}
	cfg := Config{
		Issuers:  []string{is.URL},
		Resource: resource,
		Logger:   slog.New(slog.NewTextHandler(logs, nil)),
	}
	for _, m := range mutate {
		m(&cfg)
	}
	rs, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return rs, logs
}

func verify(t *testing.T, rs *ResourceServer, token string, opts ...BearerOptions) (*Principal, error) {
	t.Helper()
	return rs.VerifyToken(context.Background(), token, opts...)
}

func mustVerify(t *testing.T, rs *ResourceServer, token string, opts ...BearerOptions) *Principal {
	t.Helper()
	p, err := verify(t, rs, token, opts...)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return p
}

func wantInvalid(t *testing.T, err, cause error) {
	t.Helper()
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("want ErrInvalidToken, got %v", err)
	}
	if cause != nil && !errors.Is(err, cause) {
		t.Fatalf("want cause %v, got %v", cause, err)
	}
	var be *BearerError
	if !errors.As(err, &be) || be.Status != http.StatusUnauthorized || be.Code != CodeInvalidToken {
		t.Fatalf("want a 401 invalid_token BearerError, got %#v", err)
	}
	// error_description is the cause's own words, never what it wraps,
	// which Error keeps for logs.
	if cause != nil && be.Description != cause.Error() {
		t.Fatalf("error_description %q, want the cause's words %q", be.Description, cause.Error())
	}
	if cause != nil && !strings.HasPrefix(be.Error(), cause.Error()) {
		t.Fatalf("Error %q does not lead with the cause %q", be.Error(), cause.Error())
	}
}

func TestVerifyBuildsThePrincipal(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)
	token := is.AccessToken(resource, testissuer.Claims{
		"org_id":         "org_1",
		"roles":          []string{"admin", "member"},
		"permissions":    []string{"doc:read"},
		"scope":          "openid files:read files:write",
		"legacy_user_id": "u-42",
	})
	p := mustVerify(t, rs, token)

	if p.Sub != "user_alice" || p.Kind != KindUser || p.ClientID != "app_123" || p.OrgID != "org_1" {
		t.Fatalf("principal: %+v", p)
	}
	if !p.HasRole("admin") || !p.HasPermission("doc:read") || !p.HasScope("files:write") || p.HasScope("files:delete") {
		t.Fatalf("roles/permissions/scopes: %+v", p)
	}
	if p.IsDelegated || p.Actor != nil || p.Token != token {
		t.Fatalf("delegation: %+v", p)
	}
	if p.Audience != resource {
		t.Fatalf("Audience %q, want the configured resource", p.Audience)
	}
	if v, ok := p.ClaimString("legacy_user_id"); !ok || v != "u-42" {
		t.Fatalf("claims template claim: %v", p.Claims)
	}
	if time.Until(p.ExpiresAt) < 10*time.Minute {
		t.Fatalf("ExpiresAt: %v", p.ExpiresAt)
	}
}

func TestVerifyKindsAndDelegation(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)

	agent := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"sub": "agt_1", "agent_instance": "ins_1"}))
	if agent.Kind != KindAgent || agent.AgentInstance != "ins_1" || agent.IsDelegated {
		t.Fatalf("agent: %+v", agent)
	}
	svc := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"sub": "sa_1", "agent_instance": "ignored"}))
	if svc.Kind != KindServiceAccount || svc.AgentInstance != "" {
		t.Fatalf("service account: %+v", svc)
	}

	delegated := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{
		"act": map[string]any{"sub": "agt_9", "agent_instance": "ins_9"},
	}))
	if !delegated.IsDelegated || delegated.Sub != "user_alice" || delegated.Kind != KindUser {
		t.Fatalf("delegated: %+v", delegated)
	}
	if delegated.Actor == nil || delegated.Actor.Sub != "agt_9" || delegated.Actor.Kind != KindAgent || delegated.Actor.AgentInstance != "ins_9" {
		t.Fatalf("actor: %+v", delegated.Actor)
	}

	conduit := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"act": map[string]any{"sub": "sa_backend"}}))
	if conduit.IsDelegated || conduit.Actor == nil || conduit.Actor.Kind != KindServiceAccount {
		t.Fatalf("conduit: %+v", conduit)
	}

	_, err := verify(t, rs, is.AccessToken(resource, testissuer.Claims{"act": map[string]any{"sub": "user_bob"}}))
	wantInvalid(t, err, ErrActor)

	for _, sub := range []string{"org_1", "usr", "alice"} {
		_, err = verify(t, rs, is.AccessToken(resource, testissuer.Claims{"sub": sub}))
		wantInvalid(t, err, ErrSubject)
	}
}

func TestVerifyReadsTheThirdPartyClient(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)

	firstParty := mustVerify(t, rs, is.AccessToken(resource, nil))
	if firstParty.ThirdPartyClient != nil {
		t.Fatalf("a first-party app's token: %+v", firstParty.ThirdPartyClient)
	}

	cimd := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{
		"client_id":          "https://client.example.com/oauth/metadata.json",
		"third_party_client": map[string]any{"id": "app_mcpclient", "origin": "cimd"},
	}))
	if c := cimd.ThirdPartyClient; c == nil || c.ID != "app_mcpclient" || c.Origin != OriginCIMD {
		t.Fatalf("a CIMD client's token: %+v", c)
	}
	if cimd.ClientID != "https://client.example.com/oauth/metadata.json" {
		t.Fatalf("client_id: %q", cimd.ClientID)
	}

	// A token a service account relayed carries the claim the exchange
	// copied from the subject token.
	relayed := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{
		"client_id":          "sa_backend",
		"act":                map[string]any{"sub": "sa_backend"},
		"third_party_client": map[string]any{"id": "app_dcrclient", "origin": "dcr"},
	}))
	if c := relayed.ThirdPartyClient; c == nil || c.ID != "app_dcrclient" || c.Origin != OriginDCR {
		t.Fatalf("a relayed token: %+v", c)
	}
	if relayed.Actor == nil || relayed.Actor.Kind != KindServiceAccount {
		t.Fatalf("relayed actor: %+v", relayed.Actor)
	}

	for _, claim := range []any{"app_x", map[string]any{"origin": "cimd"}, map[string]any{"id": 7}, []any{"app_x"}} {
		p := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"third_party_client": claim}))
		if p.ThirdPartyClient != nil {
			t.Fatalf("a malformed claim %v: %+v", claim, p.ThirdPartyClient)
		}
	}
}

func TestVerifyIssuers(t *testing.T) {
	is := testissuer.New(t)
	other := testissuer.New(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Issuers = []string{is.URL, other.URL + "/"} })

	mustVerify(t, rs, other.AccessToken(resource, nil))
	if other.JWKSFetches.Load() != 1 {
		t.Fatalf("the second issuer's keys were fetched %d times", other.JWKSFetches.Load())
	}

	stranger := testissuer.New(t)
	_, err := verify(t, rs, stranger.AccessToken(resource, nil))
	wantInvalid(t, err, ErrIssuer)
	if stranger.DiscoveryFetches.Load()+stranger.JWKSFetches.Load() != 0 {
		t.Fatal("an unaccepted issuer was called")
	}

	// A configured issuer's name on a token signed elsewhere.
	forged := stranger.AccessToken(resource, testissuer.Claims{"iss": is.URL})
	_, err = verify(t, rs, forged)
	wantInvalid(t, err, ErrSignature)
}

func TestVerifyClaims(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)
	now := time.Now()

	_, err := verify(t, rs, is.AccessToken("https://other.acme.com", nil))
	wantInvalid(t, err, ErrAudience)

	mustVerify(t, rs, is.AccessToken("", testissuer.Claims{"aud": []string{"https://other", resource}}))

	// 60 s of leeway on exp and nbf by default.
	mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"exp": now.Add(-30 * time.Second).Unix()}))
	_, err = verify(t, rs, is.AccessToken(resource, testissuer.Claims{"exp": now.Add(-2 * time.Minute).Unix()}))
	wantInvalid(t, err, ErrExpired)
	mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"nbf": now.Add(30 * time.Second).Unix()}))
	_, err = verify(t, rs, is.AccessToken(resource, testissuer.Claims{"nbf": now.Add(2 * time.Minute).Unix()}))
	wantInvalid(t, err, ErrNotYetValid)

	_, err = verify(t, rs, is.AccessToken(resource, testissuer.Claims{"exp": nil}))
	wantInvalid(t, err, ErrMissingClaim)
	_, err = verify(t, rs, is.AccessToken(resource, testissuer.Claims{"sub": nil}))
	wantInvalid(t, err, ErrMissingClaim)

	strict, _ := newRS(t, is, func(c *Config) { c.Leeway = -1 })
	_, err = verify(t, strict, is.AccessToken(resource, testissuer.Claims{"exp": now.Add(-5 * time.Second).Unix()}))
	wantInvalid(t, err, ErrExpired)
}

func TestVerifyRefusesWhatIsNotAnAccessToken(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)
	claims := testissuer.Claims{"iss": is.URL, "sub": "user_alice", "aud": resource, "exp": time.Now().Add(time.Hour).Unix()}

	// An ID token is never an access token.
	_, err := verify(t, rs, is.Sign(is.SigningKey(), map[string]any{"typ": "JWT"}, claims))
	wantInvalid(t, err, ErrTokenType)
	_, err = verify(t, rs, is.Sign(is.SigningKey(), nil, claims))
	wantInvalid(t, err, ErrTokenType)
	mustVerify(t, rs, is.Sign(is.SigningKey(), map[string]any{"typ": "application/AT+JWT"}, claims))

	_, err = verify(t, rs, testissuer.Unsigned(claims))
	wantInvalid(t, err, nil)
	_, err = verify(t, rs, is.HMACWithPublicKey(claims))
	wantInvalid(t, err, ErrAlgorithm)

	for _, junk := range []string{"not-a-jwt", "a.b", "a.b.c.d.e", strings.Repeat("a", 20000)} {
		_, err = verify(t, rs, junk)
		wantInvalid(t, err, ErrMalformed)
	}

	// An algorithm left off the allow-list.
	rsOnly, _ := newRS(t, is, func(c *Config) { c.Algorithms = []string{"ES256"} })
	_, err = verify(t, rsOnly, is.AccessToken(resource, nil))
	wantInvalid(t, err, ErrAlgorithm)

	if _, err := New(Config{Issuers: []string{is.URL}, Resource: resource, Algorithms: []string{"HS256"}}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("HS256 in the allow-list: %v", err)
	}
}

func TestKeysAreCachedAndRotationIsPickedUp(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)

	for range 3 {
		mustVerify(t, rs, is.AccessToken(resource, nil))
	}
	if n := is.JWKSFetches.Load(); n != 1 {
		t.Fatalf("JWKS fetched %d times for three requests", n)
	}

	// The issuer rotates: a token naming a kid the cache lacks refetches once.
	is.Rotate(is.NewECKey("k2"))
	mustVerify(t, rs, is.AccessToken(resource, nil))
	if n := is.JWKSFetches.Load(); n != 2 {
		t.Fatalf("JWKS fetched %d times after a rotation", n)
	}

	// A stream of unknown kids within the cooldown fetches nothing more.
	stray := is.NewRSAKey("k3")
	for range 5 {
		_, err := verify(t, rs, is.Sign(stray, map[string]any{"typ": "at+jwt"}, testissuer.Claims{
			"iss": is.URL, "sub": "user_a", "aud": resource, "exp": time.Now().Add(time.Hour).Unix(),
		}))
		wantInvalid(t, err, ErrNoMatchingKey)
	}
	if n := is.JWKSFetches.Load(); n != 2 {
		t.Fatalf("unknown kids within the cooldown fetched the JWKS %d times", n)
	}

	// The same kid as a published key, but another key: the signature fails.
	impostor := is.NewRSAKey("k1")
	_, err := verify(t, rs, is.Sign(impostor, map[string]any{"typ": "at+jwt"}, testissuer.Claims{
		"iss": is.URL, "sub": "user_a", "aud": resource, "exp": time.Now().Add(time.Hour).Unix(),
	}))
	wantInvalid(t, err, ErrSignature)
}

func TestKeysAfterTheTTL(t *testing.T) {
	is := testissuer.New(t)
	clock := time.Now()
	var mu sync.Mutex
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	advance := func(d time.Duration) { mu.Lock(); clock = clock.Add(d); mu.Unlock() }
	rs, logs := newRS(t, is, func(c *Config) { c.now = now })

	mustVerify(t, rs, is.AccessToken(resource, nil))
	advance(11 * time.Minute)
	is.FailJWKS.Store(true)
	// Expired cache, issuer down: the last good keys keep verifying.
	tok := is.AccessToken(resource, testissuer.Claims{"exp": clock.Add(time.Hour).Unix()})
	mustVerify(t, rs, tok)
	if !strings.Contains(logs.String(), "using the cached set") {
		t.Fatalf("no warning: %s", logs.String())
	}
}

func TestKeysUnavailable(t *testing.T) {
	is := testissuer.New(t)
	is.FailJWKS.Store(true)
	rs, _ := newRS(t, is)

	_, err := verify(t, rs, is.AccessToken(resource, nil))
	if !errors.Is(err, ErrKeysUnavailable) || errors.Is(err, ErrInvalidToken) {
		t.Fatalf("want ErrKeysUnavailable, got %v", err)
	}

	rec := serve(rs.RequireBearer()(okHandler()), bearerRequest(is.AccessToken(resource, nil)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d", rec.Code)
	}

	// Not cached: the issuer recovers, the next request verifies.
	is.FailJWKS.Store(false)
	mustVerify(t, rs, is.AccessToken(resource, nil))
}

func TestConcurrentVerificationFetchesOnce(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)
	token := is.AccessToken(resource, nil)

	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := rs.VerifyToken(context.Background(), token); err != nil {
				t.Errorf("verify: %v", err)
			}
		}()
	}
	wg.Wait()
	if is.DiscoveryFetches.Load() != 1 || is.JWKSFetches.Load() != 1 {
		t.Fatalf("discovery %d, JWKS %d", is.DiscoveryFetches.Load(), is.JWKSFetches.Load())
	}
}

// --- challenges and middleware ----------------------------------------------

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := PrincipalFrom(r.Context())
		_, _ = io.WriteString(w, p.Sub)
	})
}

func bearerRequest(token string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/files", nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestChallenges(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)
	meta := `resource_metadata="https://api.acme.com/.well-known/oauth-protected-resource/mcp"`

	rec := serve(rs.RequireBearer()(okHandler()), bearerRequest(""))
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "Bearer "+meta {
		t.Fatalf("no token: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["error"] != "unauthorized" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("body %v", body)
	}

	read := rs.RequireBearer(BearerOptions{Scopes: []string{"files:read", "files:write"}})
	rec = serve(read(okHandler()), bearerRequest(""))
	if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer "+meta+`, scope="files:read files:write"` {
		t.Fatalf("scopes on a 401: %q", got)
	}

	rec = serve(rs.RequireBearer()(okHandler()), bearerRequest("junk"))
	if got := rec.Header().Get("WWW-Authenticate"); rec.Code != 401 || got != "Bearer "+meta+`, error="invalid_token"` {
		t.Fatalf("invalid: %d %q", rec.Code, got)
	}

	basic := httptest.NewRequest(http.MethodGet, "/", nil)
	basic.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	rec = serve(rs.RequireBearer()(okHandler()), basic)
	if rec.Code != 401 || strings.Contains(rec.Header().Get("WWW-Authenticate"), "error=") {
		t.Fatalf("Basic is no token: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	rec = serve(read(okHandler()), bearerRequest(is.AccessToken(resource, testissuer.Claims{"scope": "files:read"})))
	want := `Bearer error="insufficient_scope", scope="files:read files:write", ` + meta
	if rec.Code != 403 || rec.Header().Get("WWW-Authenticate") != want {
		t.Fatalf("insufficient scope: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	rec = serve(read(okHandler()), bearerRequest(is.AccessToken(resource, testissuer.Claims{"scope": "files:write files:read"})))
	if rec.Code != 200 || rec.Body.String() != "user_alice" {
		t.Fatalf("allowed: %d %s", rec.Code, rec.Body.String())
	}

	plain, _ := newRS(t, is, func(c *Config) { c.Resource = "urn:acme:api" })
	rec = serve(plain.RequireBearer()(okHandler()), bearerRequest(""))
	if rec.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("non-URL identifier: %q", rec.Header().Get("WWW-Authenticate"))
	}
}

func TestRolesAndPermissions(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)
	token := is.AccessToken(resource, testissuer.Claims{"roles": []string{"editor"}, "permissions": []string{"doc:read"}})

	mustVerify(t, rs, token, BearerOptions{Roles: []string{"editor"}, Permissions: []string{"doc:read"}})

	_, err := verify(t, rs, token, BearerOptions{Roles: []string{"admin"}})
	if !errors.Is(err, ErrInsufficientPermission) || errors.Is(err, ErrInsufficientScope) {
		t.Fatalf("role: %v", err)
	}
	rec := serve(rs.RequireBearer(BearerOptions{Permissions: []string{"doc:write"}})(okHandler()), bearerRequest(token))
	if rec.Code != 403 || !strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="insufficient_permission"`) ||
		strings.Contains(rec.Header().Get("WWW-Authenticate"), "scope=") {
		t.Fatalf("permission: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}

func TestMiddlewareOnServeMux(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)
	mux := http.NewServeMux()
	mux.Handle("GET /files", rs.RequireBearer(BearerOptions{Scopes: []string{"files:read"}})(okHandler()))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	srv := httptest.NewServer(rs.WellKnown(mux))
	defer srv.Close()

	get := func(path, token string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = res.Body.Close() })
		return res
	}
	if res := get("/files", is.AccessToken(resource, nil)); res.StatusCode != 200 {
		t.Fatalf("files: %d", res.StatusCode)
	}
	if res := get("/files", ""); res.StatusCode != 401 {
		t.Fatalf("files without a token: %d", res.StatusCode)
	}
	if res := get("/health", ""); res.StatusCode != 200 {
		t.Fatalf("health: %d", res.StatusCode)
	}
	if res := get("/.well-known/oauth-protected-resource/mcp", ""); res.StatusCode != 200 {
		t.Fatalf("metadata: %d", res.StatusCode)
	}
}

// --- metadata ----------------------------------------------------------------

func TestLocalMetadata(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is, func(c *Config) {
		c.Scopes = ScopeKeys("files:read", "files:write")
		c.ResourceName = "Acme files"
	})
	if rs.MetadataURL() != "https://api.acme.com/.well-known/oauth-protected-resource/mcp" {
		t.Fatal(rs.MetadataURL())
	}
	h := rs.WellKnown(nil)
	for _, path := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"} {
		rec := serve(h, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != 200 || rec.Header().Get("Access-Control-Allow-Origin") != "*" || rec.Header().Get("Cache-Control") != "max-age=300" {
			t.Fatalf("%s: %d %v", path, rec.Code, rec.Header())
		}
		var m ProtectedResourceMetadata
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		if m.Resource != resource || m.AuthorizationServers[0] != is.URL || len(m.ScopesSupported) != 2 ||
			m.BearerMethodsSupported[0] != "header" || m.ResourceName != "Acme files" {
			t.Fatalf("metadata %+v", m)
		}
	}
	if is.DiscoveryFetches.Load() != 0 {
		t.Fatal("local metadata called the issuer")
	}

	pre := httptest.NewRequest(http.MethodOptions, "/.well-known/oauth-protected-resource/mcp", nil)
	pre.Header.Set("Access-Control-Request-Headers", "mcp-protocol-version")
	rec := serve(h, pre)
	if rec.Code != 204 || rec.Header().Get("Access-Control-Allow-Headers") != "mcp-protocol-version" {
		t.Fatalf("preflight: %d %v", rec.Code, rec.Header())
	}
	if rec := serve(h, httptest.NewRequest(http.MethodPost, "/.well-known/oauth-protected-resource", nil)); rec.Code != 405 {
		t.Fatalf("POST: %d", rec.Code)
	}
	if rec := serve(h, httptest.NewRequest(http.MethodGet, "/other", nil)); rec.Code != 404 {
		t.Fatalf("other path: %d", rec.Code)
	}

	bare, _ := newRS(t, is, func(c *Config) { c.Resource = "https://api.acme.com" })
	if p := bare.MetadataPaths(); len(p) != 1 || p[0] != "/.well-known/oauth-protected-resource" {
		t.Fatal(p)
	}
}

type mgmtAPI struct {
	srv        *httptest.Server
	metaCalls  int
	apiCalls   int
	tokens     []string
	identifier string
	fail       bool
	mu         sync.Mutex
}

func newMgmtAPI(t *testing.T) *mgmtAPI {
	m := &mgmtAPI{identifier: resource}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/apis/api_1/resource-metadata", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.metaCalls++
		m.tokens = append(m.tokens, r.Header.Get("Authorization"))
		fail := m.fail
		m.mu.Unlock()
		if fail {
			http.Error(w, "down", 500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"resource": m.identifier, "authorization_servers": []string{"https://custom.acme.com"},
			"scopes_supported": []string{"files:read"}, "resource_name": "From Pontive",
		})
	})
	mux.HandleFunc("GET /v1/apis/api_1", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.apiCalls++
		fail := m.fail
		m.mu.Unlock()
		if fail {
			http.Error(w, "down", 500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"identifier": m.identifier,
			"scopes": []map[string]any{
				{"key": "files:read", "tools": []map[string]any{{"name": "read_file"}}},
			},
		})
	})
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func TestFetchedMetadata(t *testing.T) {
	is := testissuer.New(t)
	api := newMgmtAPI(t)
	is.TokenHandler = func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("resource") != api.srv.URL {
			is.Errorf("token request: %v", r.Form)
		}
		if id, secret, _ := r.BasicAuth(); id != "sa_1" || secret != "s3cret" {
			is.Errorf("client auth: %q", id)
		}
		testissuer.TokenJSON(w, 200, map[string]any{"access_token": "mgmt-token", "token_type": "Bearer", "expires_in": 3600})
	}
	rs, _ := newRS(t, is, func(c *Config) {
		c.MetadataFetch = &MetadataFetch{APIID: "api_1", Credential: pontive.ClientCredentials{ClientID: "sa_1", ClientSecret: "s3cret"}, ManagementURL: api.srv.URL + "/mgmt/v1"}
	})
	for range 2 {
		m, err := rs.Metadata(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if m.ResourceName != "From Pontive" || len(m.AuthorizationServers) != 2 || m.AuthorizationServers[1] != is.URL {
			t.Fatalf("metadata %+v", m)
		}
	}
	if api.metaCalls != 1 || is.TokenCalls.Load() != 1 || api.tokens[0] != "Bearer mgmt-token" {
		t.Fatalf("meta calls %d, token calls %d, %v", api.metaCalls, is.TokenCalls.Load(), api.tokens)
	}

	viaFunc, _ := newRS(t, is, func(c *Config) {
		c.MetadataFetch = &MetadataFetch{APIID: "api_1", ManagementURL: api.srv.URL + "/v1", Credential: pontive.TokenFunc(func(context.Context) (string, error) {
			return "from-func", nil
		})}
	})
	if _, err := viaFunc.Metadata(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.tokens[1] != "Bearer from-func" {
		t.Fatal(api.tokens)
	}

	api.identifier = "https://someone-else.com"
	wrong, _ := newRS(t, is, func(c *Config) {
		c.MetadataFetch = &MetadataFetch{APIID: "api_1", ManagementURL: api.srv.URL, Credential: pontive.SecretKey("pontive_sk_x")}
	})
	if _, err := wrong.Metadata(context.Background()); err == nil || !strings.Contains(err.Error(), "accepts tokens for") {
		t.Fatalf("another resource: %v", err)
	}
	rec := serve(wrong.MetadataHandler(), httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != 503 {
		t.Fatalf("unavailable metadata: %d", rec.Code)
	}
}

func TestAuthorizationServerMetadataProxy(t *testing.T) {
	is := testissuer.New(t)
	off, _ := newRS(t, is)
	if rec := serve(off.WellKnown(nil), httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)); rec.Code != 404 {
		t.Fatalf("off: %d", rec.Code)
	}

	on, _ := newRS(t, is, func(c *Config) { c.AuthorizationServerMetadataProxy = true })
	for range 2 {
		rec := serve(on.WellKnown(nil), httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"token_endpoint"`) || rec.Header().Get("Access-Control-Allow-Origin") != "*" {
			t.Fatalf("on: %d %s", rec.Code, rec.Body.String())
		}
	}

	// An issuer without RFC 8414's document: its OIDC discovery document.
	discoveryOnly := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			_, _ = io.WriteString(w, `{"issuer":"x","userinfo_endpoint":"y"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer discoveryOnly.Close()
	fallback, err := New(Config{Issuers: []string{discoveryOnly.URL}, Resource: resource, AuthorizationServerMetadataProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	rec := serve(fallback.AuthorizationServerMetadataHandler(), httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "userinfo_endpoint") {
		t.Fatalf("fallback: %d %s", rec.Code, rec.Body.String())
	}
}

func TestScopeDrift(t *testing.T) {
	is := testissuer.New(t)
	rs, logs := newRS(t, is, func(c *Config) { c.Scopes = ScopeKeys("files:read") })
	for range 2 {
		mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"scope": "openid offline_access files:read files:admin"}))
	}
	if n := strings.Count(logs.String(), "files:admin"); n != 1 {
		t.Fatalf("warned %d times: %s", n, logs.String())
	}
	if strings.Contains(logs.String(), "openid") {
		t.Fatal("warned about an OIDC scope")
	}

	quiet, quietLogs := newRS(t, is)
	mustVerify(t, quiet, is.AccessToken(resource, testissuer.Claims{"scope": "anything"}))
	if quietLogs.String() != "" {
		t.Fatalf("warned without declared scopes: %s", quietLogs.String())
	}
}

// --- tool scopes --------------------------------------------------------------

var toolScopes = []Scope{
	{Key: "files:read", Tools: []Tool{{Name: "read_file"}, {Name: "list_files"}}},
	{Key: "files:write", Tools: []Tool{{Name: "write_file"}, {Name: "read_file"}}},
	{Key: "files:admin"},
}

func TestToolScopes(t *testing.T) {
	is := testissuer.New(t)
	rs, logs := newRS(t, is, func(c *Config) { c.Scopes = toolScopes })
	ctx := context.Background()

	if s, _ := rs.ScopesForTool(ctx, "read_file"); strings.Join(s, " ") != "files:read files:write" {
		t.Fatal(s)
	}
	m, _ := rs.Metadata(ctx)
	if strings.Join(m.ScopesSupported, " ") != "files:read files:write files:admin" {
		t.Fatal(m.ScopesSupported)
	}

	writer := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"scope": "files:write"}))
	if err := rs.AuthorizeTool(ctx, writer, "read_file", nil); err != nil {
		t.Fatalf("any one scope: %v", err)
	}
	err := rs.AuthorizeTool(ctx, writer, "list_files", nil)
	var be *BearerError
	if !errors.As(err, &be) || be.Status != 403 || !strings.Contains(be.WWWAuthenticate, `scope="files:read"`) {
		t.Fatalf("none held: %v", err)
	}

	for range 2 {
		err = rs.AuthorizeTool(ctx, writer, "new_tool", nil)
		if !errors.As(err, &be) || be.Status != 403 || strings.Contains(be.WWWAuthenticate, "scope=") {
			t.Fatalf("unlisted: %v", err)
		}
	}
	if strings.Count(logs.String(), "new_tool") != 1 {
		t.Fatalf("unlisted tool warnings: %s", logs.String())
	}

	allow, _ := newRS(t, is, func(c *Config) { c.Scopes = toolScopes; c.UnlistedTools = UnlistedToolsAllow })
	if err := allow.AuthorizeTool(ctx, writer, "new_tool", nil); err != nil {
		t.Fatal(err)
	}

	batch := `[{"jsonrpc":"2.0","id":1,"method":"initialize"},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file"}},{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_files"}}]`
	if err := rs.AuthorizeToolCalls(ctx, writer, []byte(batch)); !errors.Is(err, ErrInsufficientScope) {
		t.Fatalf("batch: %v", err)
	}
	for _, ok := range []string{`{"method":"tools/list"}`, `{"method":"tools/call","params":{}}`, `not json`, `[1,2]`} {
		if err := rs.AuthorizeToolCalls(ctx, writer, []byte(ok)); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
}

func TestRequireToolScopesAndRequireTool(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = toolScopes })
	var seen string
	mcp := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = string(b)
	})
	h := rs.RequireBearer()(rs.RequireToolScopes()(mcp))
	call := func(token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		return serve(h, r)
	}
	reader := is.AccessToken(resource, testissuer.Claims{"scope": "files:read"})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}}`
	if rec := call(reader, body); rec.Code != 200 || seen != body {
		t.Fatalf("allowed: %d, transport saw %q", rec.Code, seen)
	}
	rec := call(reader, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file"}}`)
	if rec.Code != 403 || !strings.Contains(rec.Header().Get("WWW-Authenticate"), `scope="files:write"`) {
		t.Fatalf("refused: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	small, _ := newRS(t, is, func(c *Config) { c.Scopes = toolScopes; c.ToolCallBodyLimit = 10 })
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+reader)
	if rec := serve(small.RequireBearer()(small.RequireToolScopes()(mcp)), r); rec.Code != 413 {
		t.Fatalf("too large: %d", rec.Code)
	}
	if rec := serve(rs.RequireToolScopes()(mcp), httptest.NewRequest(http.MethodPost, "/mcp", nil)); rec.Code != 500 {
		t.Fatalf("without RequireBearer: %d", rec.Code)
	}

	one := rs.RequireTool("write_file")(okHandler())
	if rec := serve(one, bearerRequest(reader)); rec.Code != 403 {
		t.Fatalf("RequireTool refused: %d", rec.Code)
	}
	if rec := serve(one, bearerRequest(is.AccessToken(resource, testissuer.Claims{"scope": "files:write"}))); rec.Code != 200 {
		t.Fatalf("RequireTool allowed: %d", rec.Code)
	}
}

func TestToolMapFetchedFromPontive(t *testing.T) {
	is := testissuer.New(t)
	api := newMgmtAPI(t)
	clock := time.Now()
	var mu sync.Mutex
	rs, logs := newRS(t, is, func(c *Config) {
		c.MetadataFetch = &MetadataFetch{APIID: "api_1", ManagementURL: api.srv.URL + "/v1", Credential: pontive.SecretKey("pontive_sk_x")}
		c.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	})
	ctx := context.Background()
	for range 3 {
		if s, err := rs.ScopesForTool(ctx, "read_file"); err != nil || len(s) != 1 || s[0] != "files:read" {
			t.Fatalf("%v %v", s, err)
		}
	}
	if api.apiCalls != 1 {
		t.Fatalf("api read %d times", api.apiCalls)
	}

	// A failed refresh keeps the last good map.
	mu.Lock()
	clock = clock.Add(6 * time.Minute)
	mu.Unlock()
	api.mu.Lock()
	api.fail = true
	api.mu.Unlock()
	if s, err := rs.ScopesForTool(ctx, "read_file"); err != nil || len(s) != 1 {
		t.Fatalf("after a failed refresh: %v %v", s, err)
	}
	if !strings.Contains(logs.String(), "serving the cached copy") {
		t.Fatal(logs.String())
	}

	// Configured tools win, and nothing is fetched.
	api2 := newMgmtAPI(t)
	configured, _ := newRS(t, is, func(c *Config) {
		c.Scopes = toolScopes
		c.MetadataFetch = &MetadataFetch{APIID: "api_1", ManagementURL: api2.srv.URL, Credential: pontive.SecretKey("k")}
	})
	if s, _ := configured.ScopesForTool(ctx, "write_file"); len(s) != 1 || api2.apiCalls != 0 {
		t.Fatalf("configured: %v, %d", s, api2.apiCalls)
	}
}

func TestConfigErrors(t *testing.T) {
	for _, cfg := range []Config{
		{Resource: resource},
		{Issuers: []string{""}, Resource: resource},
		{Issuers: []string{"https://x"}},
		{Issuers: []string{"https://x"}, Resource: "urn:x", MetadataFetch: &MetadataFetch{APIID: "a", ManagementURL: "https://m", Credential: pontive.SecretKey("k")}},
		{Issuers: []string{"https://x"}, Resource: resource, UnlistedTools: "maybe"},
	} {
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%+v: %v", cfg, err)
		}
	}
}

func TestConcurrentRequestsAfterARotation(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)
	mustVerify(t, rs, is.AccessToken(resource, nil))
	is.Rotate(is.NewRSAKey("k2"))
	token := is.AccessToken(resource, nil)

	var wg sync.WaitGroup
	for range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := rs.VerifyToken(context.Background(), token); err != nil {
				t.Errorf("a request after the rotation: %v", err)
			}
		}()
	}
	wg.Wait()
	if n := is.JWKSFetches.Load(); n != 2 {
		t.Fatalf("JWKS fetched %d times", n)
	}
}
