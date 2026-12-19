package approval

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// cibaIssuer plays the auth domain's CIBA endpoints.
type cibaIssuer struct {
	srv *httptest.Server

	mu       sync.Mutex
	started  []url.Values
	polls    []url.Values
	canceled []string
	basic    []string
	answers  []string // token endpoint answers in order: an OAuth error code, or "token"
}

func newCIBAIssuer(t *testing.T) *cibaIssuer {
	is := &cibaIssuer{}
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	form := func(r *http.Request) url.Values {
		_ = r.ParseForm()
		is.mu.Lock()
		defer is.mu.Unlock()
		if u, _, ok := r.BasicAuth(); ok {
			is.basic = append(is.basic, u)
		}
		return r.PostForm
	}
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		write(w, 200, map[string]any{
			"issuer":                              is.srv.URL,
			"authorization_endpoint":              is.srv.URL + "/oauth2/authorize",
			"token_endpoint":                      is.srv.URL + "/oauth2/token",
			"jwks_uri":                            is.srv.URL + "/oauth2/jwks.json",
			"backchannel_authentication_endpoint": is.srv.URL + "/oauth2/bc-authorize",
		})
	})
	mux.HandleFunc("POST /oauth2/bc-authorize", func(w http.ResponseWriter, r *http.Request) {
		f := form(r)
		is.mu.Lock()
		is.started = append(is.started, f)
		is.mu.Unlock()
		if f.Get("login_hint") == "user_nodelegation" {
			write(w, 403, map[string]string{"error": "access_denied", "error_description": "no delegation"})
			return
		}
		write(w, 200, map[string]any{"auth_req_id": "apr_1", "expires_in": 600, "interval": 5})
	})
	mux.HandleFunc("POST /oauth2/bc-authorize/cancel", func(w http.ResponseWriter, r *http.Request) {
		f := form(r)
		is.mu.Lock()
		is.canceled = append(is.canceled, f.Get("auth_req_id"))
		is.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		f := form(r)
		is.mu.Lock()
		is.polls = append(is.polls, f)
		answer := "authorization_pending"
		if len(is.answers) > 0 {
			answer, is.answers = is.answers[0], is.answers[1:]
		}
		is.mu.Unlock()
		if answer != "token" {
			write(w, 400, map[string]string{"error": answer})
			return
		}
		write(w, 200, map[string]any{
			"access_token": "delegated", "token_type": "Bearer", "expires_in": 900, "scope": "invoices:write",
			"authorization_details": []map[string]any{{"type": "pontive_action", "approval_request_id": "apr_1"}},
		})
	})
	is.srv = httptest.NewServer(mux)
	t.Cleanup(is.srv.Close)
	return is
}

// newTestCIBA records the waits instead of sleeping.
func newTestCIBA(t *testing.T, is *cibaIssuer, mutate ...func(*CIBAConfig)) (*CIBA, *[]time.Duration) {
	cfg := CIBAConfig{Issuer: is.srv.URL, ClientID: "agt_1", ClientSecret: "s3cret"}
	for _, m := range mutate {
		m(&cfg)
	}
	c, err := NewCIBA(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var waits []time.Duration
	c.sleep = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		return ctx.Err()
	}
	return c, &waits
}

var payRequest = BackchannelRequest{
	LoginHint:       "user_alice",
	OrganizationID:  "org_1",
	BindingMessage:  "Pay INV-0042, $2,500",
	Action:          PermissionAction("invoice", "invoice_pay"),
	Resource:        &Resource{Type: "invoice", ID: "res_inv42"},
	Summary:         "Pay invoice INV-0042, $2,500.00 to Globex",
	DetailsDigest:   "sha256:1051a3b271461a58566f44778b7e1ccdb4d859bafa5aae5966b1d27de8f8a414",
	RequestedExpiry: 10 * time.Minute,
	TokenResource:   "https://api.acme.com",
	Scopes:          []string{"invoices:write"},
}

func TestCIBARequestApproval(t *testing.T) {
	is := newCIBAIssuer(t)
	is.answers = []string{"authorization_pending", "slow_down", "authorization_pending", "token"}
	c, waits := newTestCIBA(t, is)

	token, err := c.RequestApproval(context.Background(), payRequest)
	if err != nil {
		t.Fatal(err)
	}
	if token.AccessToken != "delegated" || token.ApprovalRequestID != "apr_1" || token.Scope != "invoices:write" || time.Until(token.ExpiresAt) < 14*time.Minute {
		t.Fatalf("%+v", token)
	}

	// slow_down adds five seconds from then on.
	want := []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second, 10 * time.Second}
	if len(*waits) != len(want) {
		t.Fatalf("waits %v", *waits)
	}
	for i := range want {
		if (*waits)[i] != want[i] {
			t.Fatalf("waits %v", *waits)
		}
	}

	f := is.started[0]
	if f.Get("client_id") != "agt_1" || f.Get("login_hint") != "user_alice" || f.Get("organization_id") != "org_1" ||
		f.Get("binding_message") != "Pay INV-0042, $2,500" || f.Get("requested_expiry") != "600" ||
		f.Get("resource") != "https://api.acme.com" || f.Get("scope") != "invoices:write" || is.basic[0] != "agt_1" {
		t.Fatalf("bc-authorize form: %v", f)
	}
	var details []map[string]any
	if err := json.Unmarshal([]byte(f.Get("authorization_details")), &details); err != nil || len(details) != 1 {
		t.Fatalf("authorization_details: %s", f.Get("authorization_details"))
	}
	d := details[0]
	action, _ := d["action"].(map[string]any)
	resource, _ := d["resource"].(map[string]any)
	if d["type"] != "pontive_action" || action["type"] != "permission" || action["resource_type"] != "invoice" || action["permission"] != "invoice_pay" ||
		resource["id"] != "res_inv42" || d["summary"] != payRequest.Summary || d["details_digest"] != payRequest.DetailsDigest {
		t.Fatalf("authorization_details: %v", d)
	}
	for _, p := range is.polls {
		if p.Get("grant_type") != GrantTypeCIBA || p.Get("auth_req_id") != "apr_1" || p.Get("client_id") != "agt_1" {
			t.Fatalf("poll: %v", p)
		}
	}
}

func TestCIBAOutcomes(t *testing.T) {
	ctx := context.Background()

	is := newCIBAIssuer(t)
	is.answers = []string{"authorization_pending", "access_denied"}
	c, _ := newTestCIBA(t, is)
	_, err := c.RequestApproval(ctx, payRequest)
	var oe *OAuthError
	if !errors.Is(err, ErrDenied) || !errors.As(err, &oe) || oe.Code != "access_denied" {
		t.Fatalf("denied: %v", err)
	}

	is.answers = []string{"expired_token"}
	if _, err := c.RequestApproval(ctx, payRequest); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}

	// No delegation: bc-authorize refuses at once.
	req := payRequest
	req.LoginHint = "user_nodelegation"
	if _, err := c.Start(ctx, req); !errors.Is(err, ErrDenied) {
		t.Fatalf("no delegation: %v", err)
	}

	// Past expires_in, Poll stops without asking again.
	clock := time.Now()
	c.now = func() time.Time { return clock }
	p, err := c.Start(ctx, payRequest)
	if err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(11 * time.Minute)
	polls := len(is.polls)
	if _, err := c.Poll(ctx, p); !errors.Is(err, ErrExpired) || len(is.polls) != polls {
		t.Fatalf("local expiry: %v, %d polls", err, len(is.polls)-polls)
	}

	// A caller that gives up cancels its request.
	c.now = time.Now
	cctx, cancel := context.WithCancel(ctx)
	c.sleep = func(context.Context, time.Duration) error { cancel(); return context.Canceled }
	if _, err := c.RequestApproval(cctx, payRequest); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
	if len(is.canceled) != 1 || is.canceled[0] != "apr_1" {
		t.Fatalf("cancel: %v", is.canceled)
	}

	for _, bad := range []BackchannelRequest{{Action: payRequest.Action}, {LoginHint: "user_alice"}} {
		if _, err := c.Start(ctx, bad); err == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
}

func TestCIBAClientAssertion(t *testing.T) {
	is := newCIBAIssuer(t)
	is.answers = []string{"token"}
	calls := 0
	c, _ := newTestCIBA(t, is, func(cfg *CIBAConfig) {
		cfg.ClientSecret = ""
		cfg.ClientAssertion = func(context.Context) (string, error) { calls++; return "signed.jwt.assertion", nil }
	})
	if _, err := c.RequestApproval(context.Background(), BackchannelRequest{LoginHintToken: "user-token", Action: ScopeAction("api_1", "files:write")}); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(is.basic) != 0 {
		t.Fatalf("assertions %d, basic %v", calls, is.basic)
	}
	for _, f := range []url.Values{is.started[0], is.polls[0]} {
		if f.Get("client_assertion_type") != ClientAssertionTypeJWT || f.Get("client_assertion") != "signed.jwt.assertion" || f.Get("client_id") != "agt_1" {
			t.Fatalf("form: %v", f)
		}
	}
	if is.started[0].Get("login_hint_token") != "user-token" || is.started[0].Has("requested_expiry") {
		t.Fatalf("form: %v", is.started[0])
	}
}

func TestNewCIBAConfig(t *testing.T) {
	for _, cfg := range []CIBAConfig{
		{ClientID: "agt_1", ClientSecret: "s"},
		{Issuer: "https://acme.auth.us.pontive.app", ClientID: "app_1", ClientSecret: "s"},
		{Issuer: "https://acme.auth.us.pontive.app", ClientID: "agt_1"},
		{Issuer: "https://acme.auth.us.pontive.app", ClientID: "agt_1", ClientSecret: "s", ClientAssertion: func(context.Context) (string, error) { return "", nil }},
	} {
		if _, err := NewCIBA(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%+v: %v", cfg, err)
		}
	}
}

func TestCIBAConnectionAction(t *testing.T) {
	is := newCIBAIssuer(t)
	c, _ := newTestCIBA(t, is)
	ctx := context.Background()
	req := BackchannelRequest{
		LoginHint:     "user_ann",
		Action:        ConnectionAction("app_cal", "google"),
		Summary:       "Read Ann's calendar to prepare tomorrow's meeting",
		TokenResource: "https://api.acme.com",
	}
	if _, err := c.Start(ctx, req); err != nil {
		t.Fatal(err)
	}
	var details []map[string]any
	if err := json.Unmarshal([]byte(is.started[0].Get("authorization_details")), &details); err != nil || len(details) != 1 {
		t.Fatalf("authorization_details: %s", is.started[0].Get("authorization_details"))
	}
	want := `{"action":{"app_id":"app_cal","connection":"google","type":"connection"},"summary":"Read Ann's calendar to prepare tomorrow's meeting","type":"pontive_action"}`
	if got, _ := json.Marshal(details[0]); string(got) != want {
		t.Fatalf("authorization_details:\n got %s\nwant %s", got, want)
	}

	// The release spends the approval, so neither a resource nor a digest
	// binds it, and Pontive refuses both.
	withResource, withDigest := req, req
	withResource.Resource = &Resource{Type: "calendar", ID: "res_1"}
	withDigest.DetailsDigest = payRequest.DetailsDigest
	for _, r := range []BackchannelRequest{withResource, withDigest} {
		if _, err := c.Start(ctx, r); err == nil || !strings.Contains(err.Error(), "connection action") {
			t.Fatalf("%v", err)
		}
	}
	if len(is.started) != 1 {
		t.Fatalf("%d started", len(is.started))
	}
}
