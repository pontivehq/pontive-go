package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/billing"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// The billing routes the transport's holds take.
const (
	routeHold                 = "POST authz.us.pontive.com/v1/entitlements/holds"
	routeReleaseByTransaction = "POST authz.us.pontive.com/v1/entitlements/holds/release"
	routeConsume              = "POST authz.us.pontive.com/v1/entitlements/consume"
	routeHoldPrefix           = "POST authz.us.pontive.com/v1/entitlements/holds/"
)

// alice is the verified principal the calls are made for.
var alice = &resourceserver.Principal{Sub: "user_alice", Kind: resourceserver.KindUser, OrgID: "org_acme"}

// seenCall is one request a fake answered.
type seenCall struct {
	route  string
	header http.Header
	body   []byte
}

func (c seenCall) json(t testing.TB) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(c.body, &m); err != nil {
		t.Fatalf("%s: %v: %s", c.route, err, c.body)
	}
	return m
}

// fake answers requests in memory, as an http.RoundTripper: no sockets, so
// a synctest bubble's clock drives every wait. Each route answers by its
// default unless a handler is queued for it.
type fake struct {
	mu       sync.Mutex
	calls    []seenCall
	script   map[string][]http.HandlerFunc
	fallback func(route string) http.HandlerFunc
}

func newFake(fallback func(route string) http.HandlerFunc) *fake {
	return &fake{script: map[string][]http.HandlerFunc{}, fallback: fallback}
}

// then queues handlers that answer the route's next calls, in order.
func (f *fake) then(route string, handlers ...http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.script[route] = append(f.script[route], handlers...)
}

func (f *fake) RoundTrip(r *http.Request) (*http.Response, error) {
	route := r.Method + " " + r.URL.Host + r.URL.Path
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}
	f.mu.Lock()
	f.calls = append(f.calls, seenCall{route: route, header: r.Header.Clone(), body: body})
	var h http.HandlerFunc
	if q := f.script[route]; len(q) > 0 {
		h, f.script[route] = q[0], q[1:]
	}
	f.mu.Unlock()
	if h == nil {
		h = f.fallback(route)
	}
	in := r.Clone(r.Context())
	in.Body = io.NopCloser(bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h(rec, in)
	return rec.Result(), nil
}

// of is the calls to route, in order.
func (f *fake) of(route string) []seenCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []seenCall
	for _, c := range f.calls {
		if c.route == route {
			out = append(out, c)
		}
	}
	return out
}

// routes are the routes called, in order.
func (f *fake) routes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, c.route)
	}
	return out
}

// with is the calls whose route has prefix and suffix.
func (f *fake) with(prefix, suffix string) []seenCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []seenCall
	for _, c := range f.calls {
		if strings.HasPrefix(c.route, prefix) && strings.HasSuffix(c.route, suffix) {
			out = append(out, c)
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func apiError(code int, errCode string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, code, map[string]any{"error": map[string]any{"type": "error", "code": errCode, "message": errCode}})
	}
}

// billingFake is billing's holds: each hold allowed, allow on every
// feature, hold_n by transaction id, settles and releases answered.
type billingFake struct {
	*fake
	mu  sync.Mutex
	ids map[string]string // transaction id → hold id
}

func newBillingFake() *billingFake {
	b := &billingFake{ids: map[string]string{}}
	b.fake = newFake(b.answer)
	return b
}

func (b *billingFake) answer(route string) http.HandlerFunc {
	switch {
	case route == routeHold:
		return func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				TransactionID string           `json:"transaction_id"`
				Lines         []map[string]any `json:"lines"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			writeJSON(w, http.StatusOK, b.held(body.TransactionID, body.Lines, false))
		}
	case route == routeReleaseByTransaction:
		return func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"object": "hold", "status": "released"})
		}
	case route == routeConsume:
		return func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{
				"object": "entitlement_consumption", "allowed": true, "event_id": "usage_1", "replayed": false,
				"warnings": []any{}, "on_unavailable": "allow", "customer_id": "cus_acme",
			})
		}
	case strings.HasPrefix(route, routeHoldPrefix):
		return func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"object": "hold_settlement", "event_ids": []string{"usage_1"}, "hold": map[string]any{"status": "settled"}})
		}
	}
	return apiError(http.StatusNotFound, "route_not_found")
}

// held is an allowed hold's answer.
func (b *billingFake) held(txid string, lines []map[string]any, nearLimit bool) map[string]any {
	b.mu.Lock()
	id, ok := b.ids[txid]
	if !ok {
		id = fmt.Sprintf("hold_%d", len(b.ids)+1)
		b.ids[txid] = id
	}
	b.mu.Unlock()
	onUnavailable := map[string]string{}
	for _, l := range lines {
		onUnavailable[l["feature"].(string)] = "allow"
	}
	return map[string]any{
		"object": "entitlement_hold", "allowed": true, "near_limit": nearLimit, "replayed": false, "warnings": []any{},
		"on_unavailable": onUnavailable,
		"hold":           map[string]any{"hold_id": id, "status": "held", "expires_at": "2000-01-01T00:10:00Z", "lines": lines},
	}
}

// nearLimit answers a hold allowed, near the limit.
func (b *billingFake) nearLimit() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TransactionID string           `json:"transaction_id"`
			Lines         []map[string]any `json:"lines"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		writeJSON(w, http.StatusOK, b.held(body.TransactionID, body.Lines, true))
	}
}

// refusal answers a hold refused for reason on feature.
func refusal(reason, feature string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"object": "entitlement_hold", "allowed": false, "reason": reason, "feature": feature,
			"limit":          map[string]any{"type": "metered", "feature": feature, "has_access": true, "limit": "1000", "used": "990", "remaining": "10"},
			"on_unavailable": map[string]string{feature: "deny"}, "warnings": []any{},
		})
	}
}

// holds are the holds' bodies, decoded.
func (b *billingFake) holds(t testing.TB) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, c := range b.of(routeHold) {
		out = append(out, c.json(t))
	}
	return out
}

// settles are the settles' bodies, decoded, in order.
func (b *billingFake) settles(t testing.TB) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, c := range b.with(routeHoldPrefix, "/settle") {
		out = append(out, c.json(t))
	}
	return out
}

// consumes are the record-only consumes' bodies, decoded, in order.
func (b *billingFake) consumes(t testing.TB) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, c := range b.of(routeConsume) {
		out = append(out, c.json(t))
	}
	return out
}

// releases are the routes of the releases by hold id.
func (b *billingFake) releases() []string {
	var out []string
	for _, c := range b.with(routeHoldPrefix, "/release") {
		if c.route != routeReleaseByTransaction {
			out = append(out, c.route)
		}
	}
	return out
}

// newBilling is a billing client of the fake, closed when the test ends.
func newBilling(t testing.TB, b *billingFake, cfg billing.Config) *billing.Client {
	t.Helper()
	mc, err := management.New(management.Config{
		Credential:    pontive.SecretKey("pontive_sk_us_test"),
		ManagementURL: "https://api.us.pontive.com",
		HTTPClient:    &http.Client{Transport: b},
		Logger:        quiet(),
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Management = mc
	if cfg.Logger == nil {
		cfg.Logger = quiet()
	}
	bc, err := billing.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bc.Close(context.Background()) })
	return bc
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// The provider's routes.
const (
	routeChat       = "POST api.openai.test/v1/chat/completions"
	routeResponses  = "POST api.openai.test/v1/responses"
	routeEmbeddings = "POST api.openai.test/v1/embeddings"
	routeInputCount = "POST api.openai.test/v1/responses/input_tokens"
	routeMessages   = "POST api.anthropic.test/v1/messages"
	routeTokenCount = "POST api.anthropic.test/v1/messages/count_tokens"
)

// providerFake is OpenAI and Anthropic: every route answers 404 unless a
// handler is queued.
func newProviderFake() *fake {
	return newFake(func(string) http.HandlerFunc { return apiError(http.StatusNotFound, "not_found") })
}

// answerJSON answers a provider call with body, and the request id.
func answerJSON(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "req_123")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}
}

// answerStream answers a provider call with server-sent events.
func answerStream(events ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Request-Id", "req_456")
		w.Header().Set("Content-Type", "text/event-stream")
		for _, e := range events {
			_, _ = io.WriteString(w, e+"\n\n")
		}
	}
}

// answerCount answers a count endpoint with n input tokens.
func answerCount(n int) http.HandlerFunc {
	return answerJSON(fmt.Sprintf(`{"input_tokens":%d}`, n))
}

// env is a test's billing, provider and transport.
type env struct {
	billing  *billingFake
	provider *fake
	bc       *billing.Client
	rt       http.RoundTripper
	hc       *http.Client
	errs     *seen
}

type seen struct {
	mu   sync.Mutex
	errs []error
}

func (s *seen) add(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errs = append(s.errs, err)
}

func (s *seen) all() []error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]error(nil), s.errs...)
}

func newEnv(t testing.TB, opts ...TransportOption) *env {
	t.Helper()
	e := &env{billing: newBillingFake(), provider: newProviderFake(), errs: &seen{}}
	e.bc = newBilling(t, e.billing, billing.Config{OnError: e.errs.add})
	e.rt = Transport(e.provider, append([]TransportOption{Logger(quiet())}, opts...)...)
	e.hc = &http.Client{Transport: e.rt}
	return e
}

// bind binds ctx to alice.
func (e *env) bind(ctx context.Context, opts ...Option) context.Context {
	return Bind(ctx, e.bc.Entitlements.FromToken(alice), opts...)
}

// post sends one attempt of a call, as the SDKs do: retry is the
// X-Stainless-Retry-Count header.
func (e *env) post(ctx context.Context, t testing.TB, url, body string, retry int) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-provider")
	req.Header.Set(retryHeader, fmt.Sprint(retry))
	req.Header.Set("Idempotency-Key", "stainless-retry-1")
	return e.rt.RoundTrip(req)
}

// read reads a response's body whole and closes it.
func read(t testing.TB, res *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return string(b)
}

// flush waits for the settles and releases sent in the background.
func (e *env) flush(t testing.TB) {
	t.Helper()
	if err := e.bc.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// lines are a hold's or a settle's lines, by feature.
func lines(t testing.TB, body map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	ls, _ := body["lines"].([]any)
	for _, l := range ls {
		m, _ := l.(map[string]any)
		out[m["feature"].(string)] = m
	}
	return out
}

// callLines is how many of a body's lines carry the call property.
func callLines(t testing.TB, body map[string]any) int {
	t.Helper()
	n := 0
	ls, _ := body["lines"].([]any)
	for _, l := range ls {
		if p, _ := l.(map[string]any)["properties"].(map[string]any); p["call"] == true {
			n++
		}
	}
	return n
}

// featureOrder are a body's lines' features, in order.
func featureOrder(t testing.TB, body map[string]any) []string {
	t.Helper()
	var out []string
	ls, _ := body["lines"].([]any)
	for _, l := range ls {
		out = append(out, l.(map[string]any)["feature"].(string))
	}
	return out
}

// quantities are a body's lines' quantities, by feature.
func quantities(t testing.TB, body map[string]any) map[string]string {
	t.Helper()
	out := map[string]string{}
	for f, l := range lines(t, body) {
		out[f], _ = l["quantity"].(string)
	}
	return out
}
