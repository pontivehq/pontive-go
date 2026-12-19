package transactions

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/internal/respond"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// The routes the client calls, by method, host and path.
const (
	routeDecide         = "POST authz.us.pontive.com/v1/transactions/authorize"
	routeSettlePrefix   = "POST authz.us.pontive.com/v1/entitlements/holds/hold_"
	routeReleaseByTxn   = "POST authz.us.pontive.com/v1/entitlements/holds/release"
	routeConsume        = "POST authz.us.pontive.com/v1/entitlements/consume"
	routeHoldCreate     = "POST authz.us.pontive.com/v1/entitlements/holds"
	routeSettleHold1    = "POST authz.us.pontive.com/v1/entitlements/holds/hold_1/settle"
	routeReleaseHold1   = "POST authz.us.pontive.com/v1/entitlements/holds/hold_1/release"
	managementKey       = pontive.SecretKey("pontive_sk_us_test")
	allowedConsumeReply = `{"object":"decision","allowed":true,"refused_by":null,"reason":null,"transaction_id":"txn_1","customer_id":null,
		"principal":{"sub":"user_alice","act":{"sub":"agt_research","agent_instance":"pod-7f3"},"org_id":"org_acme","scope":"invoices:pay"},
		"authorization":{"allowed":true,"reason":null,"refused_side":null,"approval_request":null,"retry_after":null},
		"entitlement":{"object":"entitlement_consumption","allowed":true,"reason":null,"value":"500","limit":null,"event_id":"usage_1","replayed":false,"on_unavailable":"allow","warnings":[]},
		"explanation":null}`
)

// alice is a delegated principal: the agent agt_research acting for the
// user, in the organization org_acme.
var alice = &resourceserver.Principal{
	Sub: "user_alice", Kind: resourceserver.KindUser, OrgID: "org_acme", Token: "the-token", Audience: "https://mcp.acme.com/mcp",
	Scopes: []string{"invoices:pay"}, IsDelegated: true,
	Actor: &resourceserver.Actor{Sub: "agt_research", Kind: resourceserver.KindAgent, AgentInstance: "pod-7f3"},
}

// call is one request the fake answered.
type call struct {
	route string
	body  []byte
}

// decoded is the call's JSON body.
func (c call) decoded(t testing.TB) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(c.body, &body); err != nil {
		t.Fatalf("%s: %v: %s", c.route, err, c.body)
	}
	return body
}

// fakeAPI is the authz and ingest hosts as an http.RoundTripper, in memory,
// so a synctest bubble's clock drives every wait. Each route answers as
// scripted, in order, then as its default.
type fakeAPI struct {
	mu     sync.Mutex
	calls  []call
	script map[string][]http.HandlerFunc
}

func newFakeAPI() *fakeAPI { return &fakeAPI{script: map[string][]http.HandlerFunc{}} }

func (f *fakeAPI) then(route string, handlers ...http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.script[route] = append(f.script[route], handlers...)
}

func (f *fakeAPI) RoundTrip(r *http.Request) (*http.Response, error) {
	route := r.Method + " " + r.URL.Host + r.URL.Path
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}
	f.mu.Lock()
	f.calls = append(f.calls, call{route: route, body: body})
	var h http.HandlerFunc
	if q := f.script[route]; len(q) > 0 {
		h, f.script[route] = q[0], q[1:]
	}
	f.mu.Unlock()
	if h == nil {
		h = f.answer(route)
	}
	in := r.Clone(r.Context())
	in.Body = io.NopCloser(bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h(rec, in)
	return rec.Result(), nil
}

func (f *fakeAPI) answer(route string) http.HandlerFunc {
	switch {
	case route == routeDecide:
		return raw(http.StatusOK, allowedConsumeReply)
	case route == routeConsume:
		return raw(http.StatusOK, `{"object":"entitlement_consumption","allowed":true,"event_id":"usage_9","replayed":false,"warnings":[],"on_unavailable":"allow"}`)
	case route == routeHoldCreate:
		return raw(http.StatusOK, `{"object":"entitlement_hold","allowed":true,"hold":{"hold_id":"hold_2","status":"held","expires_at":"2099-01-01T00:00:00Z","lines":[]},"near_limit":false,"replayed":false,"warnings":[]}`)
	case route == routeReleaseByTxn:
		return apiError(http.StatusNotFound, "hold_not_found", "")
	case strings.HasPrefix(route, routeSettlePrefix) && strings.HasSuffix(route, "/settle"):
		return raw(http.StatusOK, `{"object":"hold_settlement","hold":{"object":"hold","id":"hold_1","status":"settled"},"event_ids":["usage_1"]}`)
	case strings.HasPrefix(route, routeSettlePrefix) && strings.HasSuffix(route, "/release"):
		return raw(http.StatusOK, `{"object":"hold","id":"hold_1","status":"released"}`)
	}
	return apiError(http.StatusNotFound, "route_not_found", "")
}

// of is the calls to route, in order.
func (f *fakeAPI) of(route string) []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []call
	for _, c := range f.calls {
		if c.route == route {
			out = append(out, c)
		}
	}
	return out
}

func raw(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func apiError(status int, code, retryAfter string, details ...map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		body := map[string]any{"object": "error", "type": "error", "code": code, "message": code}
		if len(details) > 0 {
			body["details"] = details
		}
		respond.JSON(status, map[string]any{"error": body}).Write(w)
	}
}

// decision answers a decision built from parts, as JSON.
func decision(parts map[string]any) http.HandlerFunc {
	d := map[string]any{
		"object": "decision", "allowed": false, "transaction_id": "txn_1",
		"principal":     map[string]any{"sub": "user_alice", "org_id": "org_acme"},
		"authorization": map[string]any{"allowed": true},
		"entitlement":   nil, "explanation": nil,
	}
	for k, v := range parts {
		d[k] = v
	}
	return func(w http.ResponseWriter, r *http.Request) { respond.JSON(http.StatusOK, d).Write(w) }
}

// errorsSeen collects what OnError receives.
type errorsSeen struct {
	mu   sync.Mutex
	errs []error
}

func (e *errorsSeen) add(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.errs = append(e.errs, err)
}

func (e *errorsSeen) all() []error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]error(nil), e.errs...)
}

// newTestClient is a client of the fake whose background failures land in
// seen, closed when the test ends.
func newTestClient(t testing.TB, f *fakeAPI, seen *errorsSeen) *Client {
	t.Helper()
	mc, err := management.New(management.Config{
		Credential:    managementKey,
		ManagementURL: "https://api.us.pontive.com",
		HTTPClient:    &http.Client{Transport: f},
		Logger:        quiet(),
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Management: mc, Logger: quiet()}
	if seen != nil {
		cfg.OnError = seen.add
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// pay is the consume the tests decide.
func pay() ConsumeRequest {
	return ConsumeRequest{
		Permission: "invoice_pay", Resource: Resource{Type: "invoice", ID: "res_inv42"},
		Feature: "ai_credits", Quantity: "12", TransactionID: "txn_1",
		Call:      Call{Name: "pay_invoice", Arguments: map[string]any{"invoice_id": "INV-0042"}},
		EventType: "tool_call", Properties: map[string]any{"tool": "pay_invoice"},
	}
}

// payDigest is pay's call digest.
const payDigest = "sha256:8f3f84e4732367e663a7e32da4c46790aca0afed4bee670bc4bb386f8d6ebf31"

// generate is the hold the tests decide.
func generate() HoldRequest {
	return HoldRequest{
		Permission: "report_generate", Resource: Resource{Type: "report", ID: "res_r1"},
		Lines: []Line{
			{Feature: "llm_input_tokens", Quantity: "2000", EventType: "llm_call", Estimated: true},
			{Feature: "llm_output_tokens", Quantity: "1000", EventType: "llm_call"},
		},
		TransactionID: "txn_1",
		Call:          Call{Name: "POST /reports/{id}/generate", Arguments: map[string]any{"path": map[string]any{"id": "res_r1"}, "query": map[string]any{}}},
	}
}

// generateDigest is generate's call digest.
const generateDigest = "sha256:58f7a5e58fd74b0f4cf5d67570aa129cde7ff5b18ee18a7b7f4fcf5f1b3966b9"

// heldReply is an allowed hold-mode decision's answer.
func heldReply(onUnavailable map[string]string) http.HandlerFunc {
	return decision(map[string]any{
		"allowed": true, "customer_id": "cus_acme",
		"entitlement": map[string]any{
			"object": "entitlement_hold", "allowed": true, "reason": nil, "limit": nil, "feature": nil,
			"hold": map[string]any{"hold_id": "hold_1", "status": "held", "expires_at": "2099-01-01T00:10:00Z", "lines": []any{
				map[string]any{"feature": "llm_input_tokens", "quantity": "2000", "event_type": "llm_call", "properties": map[string]any{"input_tokens": "2000"}},
				map[string]any{"feature": "llm_output_tokens", "quantity": "1000", "event_type": "llm_call", "properties": map[string]any{"output_tokens": "1000"}},
			}},
			"near_limit": false, "replayed": false, "warnings": []any{}, "on_unavailable": onUnavailable,
		},
	})
}
