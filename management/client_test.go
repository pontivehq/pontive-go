package management

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/internal/testissuer"
)

const testKey = "pontive_sk_sandbox_eu_abcdefghijklmnopqrstuvwxyz012345"

type call struct {
	Method, Path, Query string
	Header              http.Header
	Body                string
}

type fakeAPI struct {
	t      *testing.T
	server *httptest.Server
	mu     sync.Mutex
	calls  []call
	handle func(w http.ResponseWriter, r *http.Request, n int)
}

func newFakeAPI(t *testing.T, handle func(w http.ResponseWriter, r *http.Request, n int)) *fakeAPI {
	f := &fakeAPI{t: t, handle: handle}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.calls = append(f.calls, call{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), string(body)})
		n := len(f.calls)
		f.mu.Unlock()
		f.handle(w, r, n)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeAPI) Calls() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]call{}, f.calls...)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newTestClient(t *testing.T, f *fakeAPI, cfg Config) *Client {
	t.Helper()
	if cfg.Credential == nil {
		cfg.Credential = pontive.SecretKey(testKey)
	}
	if cfg.ManagementURL == "" {
		cfg.ManagementURL = f.server.URL + "/v1"
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.core.sleep = func(context.Context, time.Duration) error { return nil }
	return c
}

func TestHostsFromTheSecretKeysRegion(t *testing.T) {
	t.Setenv(EnvManagementURL, "")
	c, err := New(Config{Credential: pontive.SecretKey(testKey)})
	if err != nil {
		t.Fatal(err)
	}
	want := map[host]string{hostAPI: "https://api.eu.pontive.com", hostAuthz: "https://authz.eu.pontive.com", hostIngest: "https://ingest.eu.pontive.com", hostAuth: ""}
	for h, u := range want {
		if c.core.hosts[h] != u {
			t.Errorf("host %d = %q, want %q", h, c.core.hosts[h], u)
		}
	}
	if got := SecretKeyRegion("pontive_sk_au_x"); got != "au" {
		t.Errorf("SecretKeyRegion = %q", got)
	}
	if got := SecretKeyRegion("pontive_sk_sandbox_us_x"); got != "us" {
		t.Errorf("SecretKeyRegion of a sandbox key = %q", got)
	}
	if got := SecretKeyRegion("pontive_sk_live_au_x"); got != "" {
		t.Errorf("SecretKeyRegion of the retired live shape = %q", got)
	}
	if got := SecretKeyRegion("sk_live_x"); got != "" {
		t.Errorf("SecretKeyRegion of a foreign key = %q", got)
	}
}

func TestConfigFromTheEnvironment(t *testing.T) {
	t.Setenv(pontive.EnvSecretKey, "pontive_sk_au_k")
	t.Setenv(EnvManagementURL, "")
	t.Setenv(pontive.EnvInstanceID, "ins_1")
	c, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if c.core.hosts[hostAPI] != "https://api.au.pontive.com" || c.core.instanceID != "ins_1" {
		t.Errorf("hosts %v instance %q", c.core.hosts, c.core.instanceID)
	}

	t.Setenv(pontive.EnvSecretKey, "")
	if _, err := New(Config{}); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("no credential: %v", err)
	}
	if _, err := New(Config{Credential: pontive.SecretKey("opaque")}); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("no region: %v", err)
	}
	c, err = New(Config{Credential: pontive.TokenFunc(func(context.Context) (string, error) { return "t", nil }), Issuer: "https://acme.auth.us.pontive.app"})
	if err != nil || c.core.hosts[hostAPI] != "https://api.us.pontive.com" {
		t.Errorf("region from the issuer: %v %v", err, c)
	}
	c, err = New(Config{Credential: pontive.SecretKey(testKey), ManagementURL: "https://proxy.example.com/pontive/v1/", AuthzURL: "https://pdp.example.com/"})
	if err != nil {
		t.Fatal(err)
	}
	if c.core.hosts[hostAPI] != "https://proxy.example.com/pontive" || c.core.hosts[hostAuthz] != "https://pdp.example.com" || c.core.hosts[hostIngest] != "https://proxy.example.com/pontive" {
		t.Errorf("overrides: %v", c.core.hosts)
	}
}

func TestAGetSendsTheKeyAndDecodes(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		writeJSON(w, 200, map[string]any{"id": "user_1", "email": "a@example.com", "metadata": map[string]string{"plan": "pro"}})
	})
	c := newTestClient(t, f, Config{InstanceID: "ins_9"})
	u, err := c.Users.Get(context.Background(), "usr/1")
	if err != nil {
		t.Fatal(err)
	}
	if u.ID != "user_1" || u.Email != "a@example.com" || u.Metadata["plan"] != "pro" {
		t.Errorf("user %+v", u)
	}
	got := f.Calls()[0]
	if got.Method != "GET" || got.Path != "/v1/users/usr/1" {
		t.Errorf("request %s %s", got.Method, got.Path)
	}
	if got.Header.Get("Authorization") != "Bearer "+testKey || got.Header.Get("X-Pontive-Instance-ID") != "ins_9" {
		t.Errorf("headers %v", got.Header)
	}
	if !strings.HasPrefix(got.Header.Get("User-Agent"), "pontive-go/") || got.Header.Get("X-Idempotency-Key") != "" {
		t.Errorf("headers %v", got.Header)
	}
}

func TestAPathParameterIsEscaped(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		if r.URL.RawPath != "/v1/users/a%2Fb%20c" {
			t.Errorf("raw path %q", r.URL.RawPath)
		}
		writeJSON(w, 200, map[string]any{})
	})
	c := newTestClient(t, f, Config{})
	if _, err := c.Users.Get(context.Background(), "a/b c"); err != nil {
		t.Fatal(err)
	}
}

func TestQueryAndHeaderParameters(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		writeJSON(w, 200, map[string]any{"data": []any{}, "pagination": map[string]any{"page": 1, "total_pages": 1}})
	})
	c := newTestClient(t, f, Config{})
	_, err := c.Organizations.ListMembers(context.Background(), "org_1", &ListOrganizationMembersParams{Roles: []string{"admin", "member"}, Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if q := f.Calls()[0].Query; q != "limit=5&roles=admin&roles=member" {
		t.Errorf("query %q", q)
	}
	excl := false
	if _, err := c.Users.List(context.Background(), &ListUsersParams{ExcludeAnyOrganization: &excl, Search: "jo"}); err != nil {
		t.Fatal(err)
	}
	if q := f.Calls()[1].Query; q != "exclude_any_organization=false&search=jo" {
		t.Errorf("query %q", q)
	}
	body := &UpdatePasswordPolicyRequest{MinLength: Ptr(int64(12))}
	if _, err := c.Authn.PasswordPolicy.Update(context.Background(), body, &UpdatePasswordPolicyParams{IfMatch: `"v3"`}); err != nil {
		t.Fatal(err)
	}
	got := f.Calls()[2]
	if got.Header.Get("If-Match") != `"v3"` || got.Method != "PATCH" || strings.TrimSpace(got.Body) != `{"min_length":12}` {
		t.Errorf("update %s %v %s", got.Method, got.Header, got.Body)
	}
}

func TestRetriesHonourRetryAfterAndKeepTheIdempotencyKey(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, n int) {
		if n < 3 {
			w.Header().Set("Retry-After", "1")
			writeJSON(w, 503, map[string]any{"error": map[string]any{"code": "service_unavailable"}})
			return
		}
		writeJSON(w, 201, map[string]any{"id": "cus_1"})
	})
	c := newTestClient(t, f, Config{})
	var waits []time.Duration
	c.core.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	cust, err := c.Billing.Customers.Create(context.Background(), &CreateCustomerRequest{Name: Ptr("Acme")})
	if err != nil {
		t.Fatal(err)
	}
	if cust.ID != "cus_1" {
		t.Errorf("customer %v", cust)
	}
	calls := f.Calls()
	if len(calls) != 3 {
		t.Fatalf("%d calls", len(calls))
	}
	key := calls[0].Header.Get("X-Idempotency-Key")
	if len(key) != 36 || calls[1].Header.Get("X-Idempotency-Key") != key || calls[2].Header.Get("X-Idempotency-Key") != key {
		t.Errorf("idempotency keys %q %q %q", key, calls[1].Header.Get("X-Idempotency-Key"), calls[2].Header.Get("X-Idempotency-Key"))
	}
	if len(waits) != 2 || waits[0] != time.Second {
		t.Errorf("waits %v", waits)
	}
	if _, err := c.Billing.Customers.Create(context.Background(), nil, WithIdempotencyKey("mine")); err != nil {
		t.Fatal(err)
	}
	if got := f.Calls()[3].Header.Get("X-Idempotency-Key"); got != "mine" {
		t.Errorf("own key %q", got)
	}
}

func TestAPostWithoutAKeyIsRetriedOnlyOnA429(t *testing.T) {
	status := 500
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, n int) {
		writeJSON(w, status, map[string]any{"error": map[string]any{"code": "internal_error", "message": "boom"}})
	})
	c := newTestClient(t, f, Config{})
	err := c.Users.Unlock(context.Background(), "user_1")
	if !errors.Is(err, ErrServer) || len(f.Calls()) != 1 {
		t.Fatalf("500: %v after %d calls", err, len(f.Calls()))
	}
	status = 429
	err = c.Users.Unlock(context.Background(), "user_1")
	if !errors.Is(err, ErrRateLimited) || len(f.Calls()) != 4 {
		t.Fatalf("429: %v after %d calls", err, len(f.Calls()))
	}
	status = 503
	_, err = c.Users.Get(context.Background(), "user_1", WithMaxRetries(0))
	if !errors.Is(err, ErrServer) || len(f.Calls()) != 5 {
		t.Fatalf("no retries: %v after %d calls", err, len(f.Calls()))
	}
}

func TestErrorsCarryTheEnvelope(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		w.Header().Set("X-Request-ID", "req_42")
		writeJSON(w, 422, map[string]any{"error": map[string]any{
			"object": "error", "type": "validation_error", "code": "invalid_email", "message": "not an email",
			"param": "email", "details": []any{map[string]any{"field": "email", "code": "invalid_email"}},
		}})
	})
	c := newTestClient(t, f, Config{})
	_, err := c.Users.Create(context.Background(), &CreateUserRequest{Email: "nope"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("%T %v", err, err)
	}
	if apiErr.StatusCode != 422 || apiErr.Code != "invalid_email" || apiErr.Type != "validation_error" || apiErr.Param != "email" ||
		apiErr.RequestID != "req_42" || len(apiErr.Details) != 1 || !errors.Is(err, ErrUnprocessable) || errors.Is(err, ErrNotFound) {
		t.Errorf("%+v", apiErr)
	}
	if !strings.Contains(err.Error(), "invalid_email") || !strings.Contains(err.Error(), "req_42") {
		t.Errorf("message %q", err.Error())
	}
}

// pontive-spec 39, Error Handling: each actor-limit refusal, consume_busy
// and the two replay refusals match their own sentinel beside their
// status's.
func TestActorLimitRefusalsMatchTheirSentinels(t *testing.T) {
	for _, tc := range []struct {
		code      string
		status    int
		sentinel  error
		forStatus error
	}{
		{CodeActorLimitConflict, 409, ErrActorLimitConflict, ErrConflict},
		{CodeActorLimitQuotaReached, 409, ErrActorLimitQuotaReached, ErrConflict},
		{CodeActorLimitFromPlan, 409, ErrActorLimitFromPlan, ErrConflict},
		{CodeActorLimitNotAllowed, 403, ErrActorLimitNotAllowed, ErrForbidden},
		{CodeActorLimitNotEditable, 403, ErrActorLimitNotEditable, ErrForbidden},
		{CodeActorLimitTargetInvalid, 422, ErrActorLimitTargetInvalid, ErrUnprocessable},
		{CodeActorLimitMeasureUnsupported, 422, ErrActorLimitMeasureUnsupported, ErrUnprocessable},
		{CodeConsumeBusy, 429, ErrConsumeBusy, ErrRateLimited},
		{CodeIdempotencyKeyReused, 422, ErrIdempotencyKeyReused, ErrUnprocessable},
		{CodeIdempotencyKeyExhausted, 422, ErrIdempotencyKeyExhausted, ErrUnprocessable},
	} {
		t.Run(tc.code, func(t *testing.T) {
			f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
				w.Header().Set("Retry-After", "0")
				writeJSON(w, tc.status, map[string]any{"error": map[string]any{"code": tc.code, "param": "target.actor_id"}})
			})
			c := newTestClient(t, f, Config{})
			_, err := c.Billing.ActorLimits.Update(context.Background(), "alim_1", &UpdateActorLimitRequest{Allowance: Ptr("10")})
			var apiErr *APIError
			if !errors.Is(err, tc.sentinel) || !errors.Is(err, tc.forStatus) || !errors.As(err, &apiErr) || apiErr.Param != "target.actor_id" {
				t.Fatalf("%v", err)
			}
			matched := 0
			for _, sentinel := range []error{
				ErrActorLimitConflict, ErrActorLimitQuotaReached, ErrActorLimitFromPlan, ErrActorLimitNotAllowed,
				ErrActorLimitNotEditable, ErrActorLimitTargetInvalid, ErrActorLimitMeasureUnsupported, ErrConsumeBusy,
				ErrIdempotencyKeyReused, ErrIdempotencyKeyExhausted,
			} {
				if errors.Is(err, sentinel) {
					matched++
				}
			}
			if matched != 1 {
				t.Errorf("matches %d code sentinels, want 1", matched)
			}
		})
	}
	// A code matches its sentinel only at the status it is documented at.
	wrong := &APIError{StatusCode: 422, Code: CodeActorLimitConflict}
	if errors.Is(wrong, ErrActorLimitConflict) || !errors.Is(wrong, ErrUnprocessable) {
		t.Errorf("a 422 actor_limit_conflict: %v", wrong)
	}
}

func TestRetryAfterIsReadOffTheRefusal(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   time.Duration
		ok     bool
	}{
		{"3", 3 * time.Second, true},
		{"0.5", 500 * time.Millisecond, true},
		{"", 0, false},
		{"-1", 0, false},
		{"NaN", 0, false},
		{"soon", 0, false},
		{"1e30", 24 * time.Hour, true},
	} {
		h := http.Header{}
		if tc.header != "" {
			h.Set("Retry-After", tc.header)
		}
		if d, ok := (&APIError{Header: h}).RetryAfter(); d != tc.want || ok != tc.ok {
			t.Errorf("Retry-After %q: %v %v", tc.header, d, ok)
		}
	}
	h := http.Header{}
	h.Set("Retry-After", time.Now().Add(30*time.Second).UTC().Format(http.TimeFormat))
	if d, ok := (&APIError{Header: h}).RetryAfter(); !ok || d <= 25*time.Second || d > 30*time.Second {
		t.Errorf("an HTTP date: %v %v", d, ok)
	}
}

// A request's list is left out when nil or, where it may be null, unset: an
// empty one is sent, and clears what the API replaces whole.
func TestAnEmptyRequestListIsSent(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		writeJSON(w, 200, map[string]any{"object": "actor_limit", "id": "alim_1"})
	})
	c := newTestClient(t, f, Config{})
	ctx := context.Background()
	if _, err := c.Billing.ActorLimits.Update(ctx, "alim_1", &UpdateActorLimitRequest{WarnAt: Value([]int64{})}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Billing.ActorLimits.Update(ctx, "alim_1", &UpdateActorLimitRequest{Allowance: Ptr("10")}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Billing.Settings.Update(ctx, &UpdateBillingSettingsRequest{DefaultActorLimits: Value([]ActorLimitParamsInput{})}, nil); err != nil {
		t.Fatal(err)
	}
	calls := f.Calls()
	for i, want := range []string{`{"warn_at":[]}`, `{"allowance":"10"}`, `{"default_actor_limits":[]}`} {
		if strings.TrimSpace(calls[i].Body) != want {
			t.Errorf("call %d: %s, want %s", i, calls[i].Body, want)
		}
	}
}

// pontive-spec 39, Actor limits, Decision: on actor_limit_reached a
// decision's limit is the actor limit that refused, never the feature's.
func TestADecisionsLimitIsTypedByItsReason(t *testing.T) {
	refused := `{"actor_limit_id":"alim_01","source":"customer","target":{"type":"actor","actor_type":"agent","actor_id":"agt_research","per":null},"counts":null,"measure":{"feature":"ai_credits","pricing_unit":null},"allowance":"100","used":"96"}`
	metered := `{"allowance":"1000","used":"12","remaining":"988","limit":"hard","overage":"block","meter_id":"mtr_1"}`
	var answer string
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, answer)
	})
	c := newTestClient(t, f, Config{AuthzURL: f.server.URL})
	ctx := context.Background()

	answer = `{"object":"entitlement_check","allowed":false,"value":"1000","reason":"actor_limit_reached","limit":` + refused + `,"warnings":[]}`
	check, err := c.Billing.Entitlements.Check(ctx, &CheckEntitlementRequest{CustomerID: Ptr("cus_1"), Feature: Ptr("ai_credits")})
	if err != nil {
		t.Fatal(err)
	}
	if l := check.ActorLimitReached(); l == nil || l.ActorLimitID != "alim_01" || l.Source != "customer" || valueOr(l.Used, "") != "96" ||
		valueOr(l.Target.ActorID, "") != "agt_research" || valueOr(l.Measure.Feature, "") != "ai_credits" || check.MeteredLimit() != nil {
		t.Errorf("check: %+v", l)
	}
	answer = `{"object":"entitlement_consumption","allowed":false,"value":"1000","reason":"actor_limit_reached","limit":` + refused + `,"event_id":null,"replayed":false,"warnings":[]}`
	consume, err := c.Billing.Entitlements.Consume(ctx, &ConsumeEntitlementRequest{CustomerID: Ptr("cus_1"), Feature: Ptr("ai_credits"), TransactionID: Ptr("t")})
	if err != nil {
		t.Fatal(err)
	}
	if l := consume.ActorLimitReached(); l == nil || l.Allowance != "100" || consume.MeteredLimit() != nil {
		t.Errorf("consume: %+v", l)
	}
	var mine CheckMyEntitlementResponse
	if err := json.Unmarshal([]byte(`{"allowed":false,"reason":"actor_limit_reached","limit":`+refused+`}`), &mine); err != nil {
		t.Fatal(err)
	}
	if l := mine.ActorLimitReached(); l == nil || l.ActorLimitID != "alim_01" {
		t.Errorf("the end user's check: %+v", l)
	}

	answer = `{"object":"entitlement_check","allowed":false,"value":"1000","reason":"allowance_exhausted","limit":` + metered + `,"warnings":[]}`
	check, err = c.Billing.Entitlements.Check(ctx, &CheckEntitlementRequest{CustomerID: Ptr("cus_1"), Feature: Ptr("ai_credits")})
	if err != nil {
		t.Fatal(err)
	}
	if m := check.MeteredLimit(); m == nil || m.Remaining != "988" || check.ActorLimitReached() != nil {
		t.Errorf("metered: %+v", m)
	}
	answer = `{"object":"entitlement_check","allowed":true,"value":true,"reason":null,"limit":null,"warnings":[]}`
	check, err = c.Billing.Entitlements.Check(ctx, &CheckEntitlementRequest{CustomerID: Ptr("cus_1"), Feature: Ptr("sso")})
	if err != nil {
		t.Fatal(err)
	}
	if check.MeteredLimit() != nil || check.ActorLimitReached() != nil {
		t.Errorf("a boolean feature has no limit")
	}
	var none *CheckEntitlementResponse
	if none.ActorLimitReached() != nil || none.MeteredLimit() != nil {
		t.Errorf("a nil answer")
	}
}

func TestPagesAreWalked(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		page := r.URL.Query().Get("page")
		var n int
		data := []map[string]any{}
		switch page {
		case "1":
			n, data = 1, []map[string]any{{"id": "user_1"}, {"id": "user_2"}}
		case "2":
			n, data = 2, []map[string]any{{"id": "user_3"}}
		}
		writeJSON(w, 200, map[string]any{"data": data, "pagination": map[string]any{"page": n, "total_pages": 2}})
	})
	c := newTestClient(t, f, Config{})
	var ids []string
	for u, err := range c.Users.All(context.Background(), &ListUsersParams{Limit: 2}) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, u.ID)
	}
	if strings.Join(ids, ",") != "user_1,user_2,user_3" || len(f.Calls()) != 2 {
		t.Errorf("ids %v after %d calls", ids, len(f.Calls()))
	}
	if f.Calls()[1].Query != "limit=2&page=2" {
		t.Errorf("second page query %q", f.Calls()[1].Query)
	}
	// Breaking out stops the fetching.
	for _, err := range c.Users.All(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		break
	}
	if len(f.Calls()) != 3 {
		t.Errorf("%d calls after a break", len(f.Calls()))
	}
}

func TestCursorsAreWalked(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		switch r.URL.Query().Get("after") {
		case "":
			writeJSON(w, 200, map[string]any{"data": []any{map[string]any{"id": "a"}}, "next_cursor": "c1"})
		case "c1":
			writeJSON(w, 200, map[string]any{"data": []any{map[string]any{"id": "b"}}, "next_cursor": ""})
		}
	})
	c := newTestClient(t, f, Config{})
	var n int
	for entry, err := range c.Logs.AllAuditLogs(context.Background(), &ListAuditLogsParams{Action: []string{"user.*"}}) {
		if err != nil {
			t.Fatal(err)
		}
		if entry["id"] == nil {
			t.Errorf("entry %v", entry)
		}
		n++
	}
	if n != 2 || f.Calls()[1].Query != "action=user.%2A&after=c1" {
		t.Errorf("%d entries, second query %q", n, f.Calls()[1].Query)
	}
}

func TestAnErrorEndsTheIteration(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		writeJSON(w, 403, map[string]any{"error": map[string]any{"code": "permission_denied"}})
	})
	c := newTestClient(t, f, Config{})
	var errs int
	for _, err := range c.Users.All(context.Background(), nil) {
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("err %v", err)
		}
		errs++
	}
	if errs != 1 {
		t.Errorf("%d errors", errs)
	}
}

func TestClientCredentialsAreExchangedAndRenewedOnA401(t *testing.T) {
	is := testissuer.New(t)
	var issued atomic.Int32
	is.TokenHandler = func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "client_credentials" || !strings.HasPrefix(r.Form.Get("resource"), "http://127.0.0.1") {
			t.Errorf("token form %v", r.Form)
		}
		n := issued.Add(1)
		testissuer.TokenJSON(w, 200, map[string]any{"access_token": fmt.Sprint("tok", n), "token_type": "Bearer", "expires_in": 3600})
	}
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, n int) {
		if r.Header.Get("Authorization") == "Bearer tok1" && n > 1 {
			writeJSON(w, 401, map[string]any{"error": map[string]any{"code": "invalid_token"}})
			return
		}
		writeJSON(w, 200, map[string]any{"id": "user_1"})
	})
	c := newTestClient(t, f, Config{Credential: pontive.ClientCredentials{ClientID: "sa_1", ClientSecret: "s"}, Issuer: is.URL})
	for range 2 {
		if _, err := c.Users.Get(context.Background(), "user_1"); err != nil {
			t.Fatal(err)
		}
	}
	calls := f.Calls()
	if issued.Load() != 2 || len(calls) != 3 || calls[0].Header.Get("Authorization") != "Bearer tok1" || calls[2].Header.Get("Authorization") != "Bearer tok2" {
		t.Errorf("issued %d, calls %d", issued.Load(), len(calls))
	}
}

func TestOnResponseReadsTheETagAndFilesAreBytes(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		if strings.HasSuffix(r.URL.Path, "/pdf") {
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = w.Write([]byte("%PDF-1.7"))
			return
		}
		w.Header().Set("ETag", `"v7"`)
		writeJSON(w, 200, map[string]any{"min_length": 10})
	})
	c := newTestClient(t, f, Config{})
	var etag string
	p, err := c.Authn.PasswordPolicy.Get(context.Background(), OnResponse(func(r *http.Response) { etag = r.Header.Get("ETag") }))
	if err != nil || etag != `"v7"` || p.MinLength != 10 {
		t.Errorf("policy %+v etag %q err %v", p, etag, err)
	}
	pdf, err := c.Billing.Invoices.GetPDF(context.Background(), "in_1", nil)
	if err != nil || string(pdf) != "%PDF-1.7" || f.Calls()[1].Header.Get("Accept") != "*/*" {
		t.Errorf("pdf %q err %v", pdf, err)
	}
}

func TestBillingIsTypedAndTheAuthzAndIngestHosts(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		writeJSON(w, 200, map[string]any{"id": "cus_1", "object": "customer", "name": "Acme"})
	})
	c := newTestClient(t, f, Config{AuthzURL: f.server.URL, IngestURL: f.server.URL})
	cust, err := c.Billing.Customers.Create(context.Background(), &CreateCustomerRequest{Name: Ptr("Acme")})
	if err != nil || valueOr(cust.Name, "") != "Acme" || cust.Object != "customer" {
		t.Fatalf("customer %v %v", cust, err)
	}
	if _, err := c.Authz.EvaluateAccess(context.Background(), &AuthZENEvaluation{}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Billing.Usage.CreateEvents(context.Background(), []SentUsageEventInput{{EventType: Ptr("api_call")}}); err != nil {
		t.Fatal(err)
	}
	paths := []string{}
	for _, cl := range f.Calls() {
		paths = append(paths, cl.Method+" "+cl.Path)
	}
	if strings.Join(paths, "|") != "POST /v1/billing/customers|POST /access/v1/evaluation|POST /v1/usage/events" {
		t.Errorf("paths %v", paths)
	}
	if f.Calls()[0].Body != `{"name":"Acme"}` {
		t.Errorf("body %q", f.Calls()[0].Body)
	}
}

// There is no user billing subject: a subject is an organization or an
// external id, resolved to its own Customer, with no context organization to
// act in (pontive-spec 54-personal-organizations.md, D10).
func TestEntitlementsAreCheckedForAnOrganizationWithNoContextOrganization(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		writeJSON(w, 200, map[string]any{"object": "entitlement_check", "allowed": true})
	})
	c := newTestClient(t, f, Config{AuthzURL: f.server.URL})
	subject := &EntitlementSubjectInput{Type: Ptr("organization"), ID: Ptr("org_1")}
	if _, err := c.Billing.Entitlements.Check(context.Background(), &CheckEntitlementRequest{Subject: subject, Feature: Ptr("sso")}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Billing.Entitlements.Get(context.Background(), &GetEntitlementsParams{SubjectType: "organization", SubjectID: "org_1"}); err != nil {
		t.Fatal(err)
	}
	calls := f.Calls()
	if calls[0].Path != "/v1/entitlements/check" || calls[0].Body != `{"feature":"sso","subject":{"id":"org_1","type":"organization"}}` {
		t.Errorf("check %s %q", calls[0].Path, calls[0].Body)
	}
	if calls[1].Path != "/v1/billing/entitlements" || calls[1].Query != "subject_id=org_1&subject_type=organization" {
		t.Errorf("list %s %q", calls[1].Path, calls[1].Query)
	}
	for _, v := range []any{CheckEntitlementRequest{}, GetEntitlementsParams{}, EntitlementSet{}} {
		if _, ok := reflect.TypeOf(v).FieldByName("ContextOrganizationID"); ok {
			t.Errorf("%T has ContextOrganizationID", v)
		}
	}
}

func TestMeIsServedOnTheAuthDomain(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		writeJSON(w, 200, map[string]any{"id": "user_1"})
	})
	meToken := pontive.TokenFunc(func(context.Context) (string, error) { return "me-token", nil })
	c, err := New(Config{Credential: meToken, Issuer: f.server.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Me.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.Calls()[0]; got.Path != "/v1/me" || got.Header.Get("Authorization") != "Bearer me-token" {
		t.Errorf("%s %v", got.Path, got.Header)
	}
	// With no region, only the auth domain is reachable.
	if _, err := c.Users.Get(context.Background(), "user_1"); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("users without a region: %v", err)
	}
	k := newTestClient(t, f, Config{})
	if _, err := k.Me.Get(context.Background()); !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "Issuer") {
		t.Errorf("me without an issuer: %v", err)
	}
}

func TestAConnectionErrorIsTyped(t *testing.T) {
	f := newFakeAPI(t, func(http.ResponseWriter, *http.Request, int) {})
	url := f.server.URL
	f.server.Close()
	c := newTestClient(t, f, Config{ManagementURL: url})
	_, err := c.Users.Get(context.Background(), "user_1")
	var ce *ConnectionError
	if !errors.As(err, &ce) {
		t.Fatalf("%T %v", err, err)
	}
}

func TestEveryOnResponseIsCalledWithTheBodyFromItsStart(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		w.Header().Set("ETag", `"v7"`)
		writeJSON(w, 200, map[string]any{"min_length": 10, "added_later": true})
	})
	c := newTestClient(t, f, Config{})
	var order []string
	var first, second []byte
	p, err := c.Authn.PasswordPolicy.Get(context.Background(),
		OnResponse(func(r *http.Response) { order = append(order, "first"); first, _ = io.ReadAll(r.Body) }),
		OnResponse(nil),
		OnResponse(func(r *http.Response) { order = append(order, "second"); second, _ = io.ReadAll(r.Body) }),
	)
	if err != nil || p.MinLength != 10 {
		t.Fatalf("policy %+v err %v", p, err)
	}
	if strings.Join(order, ",") != "first,second" || !strings.Contains(string(first), `"added_later":true`) || string(first) != string(second) {
		t.Errorf("order %v, first %q, second %q", order, first, second)
	}
}
