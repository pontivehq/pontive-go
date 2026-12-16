package billing

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/management"
)

// The routes the client calls, by method, host and path: lookups, checks and
// consumes on the authz host, usage on the ingest host.
const (
	routeLookup  = "GET authz.us.pontive.com/v1/entitlements/customer"
	routeCheck   = "POST authz.us.pontive.com/v1/entitlements/check"
	routeConsume = "POST authz.us.pontive.com/v1/entitlements/consume"
	routeIngest  = "POST ingest.us.pontive.com/v1/usage/events"
	routeHold    = "POST authz.us.pontive.com/v1/entitlements/holds"
	// routeReleaseByTransaction releases a hold by its transaction id.
	routeReleaseByTransaction = "POST authz.us.pontive.com/v1/entitlements/holds/release"
	// routeHoldPrefix is a hold's own routes, …/{hold_id}/settle and
	// …/{hold_id}/release.
	routeHoldPrefix = "POST authz.us.pontive.com/v1/entitlements/holds/"
)

// managementKey is the secret key the test clients send.
const managementKey = pontive.SecretKey("pontive_sk_us_test")

// call is one request the fake answered.
type call struct {
	route  string
	header http.Header
	query  url.Values
	body   []byte
}

// fakeAPI is the management API's authz and ingest hosts as an
// http.RoundTripper, in memory: no sockets, so a synctest bubble's clock
// drives every wait. Each route answers as the API does unless a scripted
// handler is queued for it.
type fakeAPI struct {
	mu        sync.Mutex
	customers map[string]string // org_… → cus_…
	calls     []call
	script    map[string][]http.HandlerFunc
}

func newFakeAPI(customers map[string]string) *fakeAPI {
	return &fakeAPI{customers: customers, script: map[string][]http.HandlerFunc{}}
}

// then queues handlers that answer the route's next calls, in order.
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
	f.calls = append(f.calls, call{route: route, header: r.Header.Clone(), query: r.URL.Query(), body: body})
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

// answer is the route's answer when nothing is scripted.
func (f *fakeAPI) answer(route string) http.HandlerFunc {
	switch route {
	case routeLookup:
		return func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			f.mu.Lock()
			id, ok := f.customers[q.Get("subject_id")]
			f.mu.Unlock()
			if q.Get("subject_type") != "organization" || !ok {
				apiError(w, http.StatusNotFound, "customer_not_found")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"object": "entitlement_customer", "customer_id": id, "status": "active"})
		}
	case routeIngest:
		return func(w http.ResponseWriter, r *http.Request) {
			var events []map[string]any
			_ = json.NewDecoder(r.Body).Decode(&events)
			writeJSON(w, http.StatusAccepted, map[string]any{"object": "ingest_result", "accepted": len(events), "duplicates": 0, "rejected": 0, "results": []any{}})
		}
	case routeCheck:
		return func(w http.ResponseWriter, r *http.Request) {
			if !f.payerKnown(w, r) {
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"object": "entitlement_check", "allowed": true, "warnings": []any{}})
		}
	case routeConsume:
		return func(w http.ResponseWriter, r *http.Request) {
			if !f.payerKnown(w, r) {
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"object": "entitlement_consumption", "allowed": true, "event_id": "usage_1", "warnings": []any{}})
		}
	case routeHold:
		return func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				TransactionID string           `json:"transaction_id"`
				Lines         []map[string]any `json:"lines"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			onUnavailable := map[string]string{}
			for _, l := range body.Lines {
				onUnavailable[l["feature"].(string)] = "allow"
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"object": "entitlement_hold", "allowed": true, "near_limit": false, "replayed": false, "warnings": []any{},
				"on_unavailable": onUnavailable,
				"hold":           map[string]any{"hold_id": "hold_1", "status": "held", "expires_at": "2000-01-01T00:10:00Z", "lines": body.Lines},
			})
		}
	case routeReleaseByTransaction:
		return func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"object": "hold", "hold_id": "hold_1", "status": "released"})
		}
	}
	if strings.HasPrefix(route, routeHoldPrefix) {
		return func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(route, "/settle"):
				writeJSON(w, http.StatusOK, map[string]any{"object": "hold_settlement", "event_ids": []string{"usage_1"}, "hold": map[string]any{"status": "settled"}})
			default:
				writeJSON(w, http.StatusOK, map[string]any{"object": "hold", "status": "released"})
			}
		}
	}
	return func(w http.ResponseWriter, r *http.Request) { apiError(w, http.StatusNotFound, "route_not_found") }
}

// payerKnown answers a check's or a consume's subject as billing does: an
// organization with no Customer is 404 customer_not_found.
func (f *fakeAPI) payerKnown(w http.ResponseWriter, r *http.Request) bool {
	var body struct {
		Subject *struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"subject"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Subject == nil {
		return true
	}
	f.mu.Lock()
	_, ok := f.customers[body.Subject.ID]
	f.mu.Unlock()
	if body.Subject.Type != "organization" || !ok {
		apiError(w, http.StatusNotFound, "customer_not_found")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"type": "error", "code": code, "message": code}})
}

// status answers a refusal with code, and Retry-After when retryAfter is set.
func status(code int, errCode, retryAfter string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		apiError(w, code, errCode)
	}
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

func (f *fakeAPI) count(route string) int { return len(f.of(route)) }

// batches are the ingest requests' bodies, decoded.
func (f *fakeAPI) batches(t testing.TB) [][]map[string]any {
	t.Helper()
	var out [][]map[string]any
	for _, c := range f.of(routeIngest) {
		var events []map[string]any
		if err := json.Unmarshal(c.body, &events); err != nil {
			t.Fatalf("an ingest body: %v: %s", err, c.body)
		}
		out = append(out, events)
	}
	return out
}

// events are every event ingest received, in order.
func (f *fakeAPI) events(t testing.TB) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, b := range f.batches(t) {
		out = append(out, b...)
	}
	return out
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

// newTestClient is a client of the fake, closed when the test ends.
func newTestClient(t testing.TB, f *fakeAPI, cfg Config) *Client {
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
	cfg.Management = mc
	if cfg.Logger == nil {
		cfg.Logger = quiet()
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close(context.Background()) })
	return b
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
