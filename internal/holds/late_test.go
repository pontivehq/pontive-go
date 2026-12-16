package holds

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"sync"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/management"
)

// fakeBilling is billing-svc's usage events as its record-only consume, a
// hold's settle and its expiry store them (billing-svc 1.68.0,
// internal/service/entitlements/holds_settle.go and consume.go): one
// event per transaction id per Customer. A record-only consume stores its
// event or answers the one stored, replayed. A settle gives each line the
// first held line of its feature not yet taken, n its place from 1, and
// stores the line's event under {transaction_id}:{n} unless one is stored,
// on conflict do nothing; an expiry does so for every held line at its held
// quantity. A line of zero stores nothing.
type fakeBilling struct {
	mu     sync.Mutex
	events map[string]event // transaction id → event
	next   int
	down   int // answers 503 to this many next requests
	calls  []map[string]any
}

type event struct {
	ID         string
	Feature    string
	Quantity   string
	EventType  string
	Properties map[string]any
	Estimated  bool
}

func newFakeBilling() *fakeBilling { return &fakeBilling{events: map[string]event{}} }

func (f *fakeBilling) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	f.mu.Lock()
	defer f.mu.Unlock()
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	f.calls = append(f.calls, body)
	switch {
	case f.down > 0:
		f.down--
		rec.WriteHeader(http.StatusServiceUnavailable)
		_, _ = rec.WriteString(`{"error":{"type":"internal_error","code":"unavailable","message":"down"}}`)
	case r.Method != http.MethodPost || r.URL.Path != "/v1/entitlements/consume" || body["record_only"] != true:
		rec.WriteHeader(http.StatusNotFound)
		_, _ = rec.WriteString(`{"error":{"type":"not_found","code":"route_not_found","message":"only a record-only consume"}}`)
	default:
		tid, _ := body["transaction_id"].(string)
		props, _ := body["properties"].(map[string]any)
		id, replayed := f.store(tid, event{
			Feature: str(body["feature"]), Quantity: str(body["quantity"]), EventType: str(body["event_type"]), Properties: props,
		})
		out, _ := json.Marshal(map[string]any{
			"object": "entitlement_consumption", "allowed": true, "reason": nil, "value": nil, "limit": nil,
			"event_id": id, "replayed": replayed, "warnings": []any{}, "explanation": nil, "on_unavailable": "allow", "customer_id": "cus_acme",
		})
		_, _ = rec.Write(out)
	}
	return rec.Result(), nil
}

// store keeps e under tid unless an event is stored there, which it answers.
func (f *fakeBilling) store(tid string, e event) (string, bool) {
	if prior, ok := f.events[tid]; ok {
		return prior.ID, true
	}
	f.next++
	e.ID = "usage_" + strconv.Itoa(f.next)
	f.events[tid] = e
	return e.ID, false
}

// settle settles a hold that landed, as billing-svc's SettleHold does, and
// answers its event ids.
func (f *fakeBilling) settle(t *testing.T, txid string, held []Line, lines []Line) []string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	taken := make([]bool, len(held))
	var ids []string
	for _, l := range lines {
		n := -1
		for i, h := range held {
			if !taken[i] && h.Feature == l.Feature {
				n = i
				break
			}
		}
		if n < 0 {
			t.Fatalf("hold_lines_invalid: %s", l.Feature)
		}
		taken[n] = true
		if zero(l.Quantity) {
			continue
		}
		props := merged(held[n].Properties, l.Properties)
		id, _ := f.store(txid+":"+strconv.Itoa(n+1), event{Feature: l.Feature, Quantity: l.Quantity, EventType: held[n].EventType, Properties: props})
		ids = append(ids, id)
	}
	return ids
}

// expire records a hold that landed at its held quantities, marked
// estimated, as billing-svc's expiry does.
func (f *fakeBilling) expire(txid string, held []Line) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, h := range held {
		if zero(h.Quantity) {
			continue
		}
		f.store(txid+":"+strconv.Itoa(i+1), event{Feature: h.Feature, Quantity: h.Quantity, EventType: h.EventType, Properties: h.Properties, Estimated: true})
	}
}

// recorded is the events stored, by transaction id.
func (f *fakeBilling) recorded() map[string]event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.events)
}

func str(v any) string { s, _ := v.(string); return s }

func lateFor(t *testing.T, f *fakeBilling, txid string) Late {
	t.Helper()
	api, err := management.New(management.Config{
		Credential: pontive.SecretKey("pontive_sk_us_test"), ManagementURL: "https://api.us.pontive.com",
		HTTPClient: &http.Client{Transport: f}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return Late{
		API: api, Payer: Payer{OrgID: "org_acme"}, TransactionID: txid,
		Attribution: Attribution{Actor: &management.ActorInput{Type: management.Ptr("agent"), ID: management.Ptr("agt_research")}},
	}
}

// The hold the call would have made: line 1 carries the call marker.
var callHeld = []Line{
	{Feature: "llm_input_tokens", Quantity: "1200", EventType: "llm_call", Properties: map[string]any{"model": "gpt-x", "call": true}},
	{Feature: "llm_cached_input_tokens", Quantity: "1", EventType: "llm_call", Properties: map[string]any{"model": "gpt-x"}},
	{Feature: "llm_output_tokens", Quantity: "800", EventType: "llm_call", Properties: map[string]any{"model": "gpt-x"}},
}

// What the call used: no cached input, so that line is left out.
var callSettled = []Line{
	{Feature: "llm_input_tokens", Quantity: "900", Properties: map[string]any{"request_id": "req_1", "call": true}},
	{Feature: "llm_output_tokens", Quantity: "40", Properties: map[string]any{"request_id": "req_1"}},
}

// TestLateHoldRecordsWhatASettleWould: each settle line is recorded under
// the id, event type and properties billing's settle gives it, the call
// marker on one event, and a settle of a hold that did land, after it,
// stores nothing again and answers those events.
func TestLateHoldRecordsWhatASettleWould(t *testing.T) {
	f := newFakeBilling()
	l := lateFor(t, f, "txn_1")
	if err := l.Settle(t.Context(), callHeld, callSettled); err != nil {
		t.Fatal(err)
	}
	got := f.recorded()
	want := map[string]event{
		"txn_1:1": {ID: "usage_1", Feature: "llm_input_tokens", Quantity: "900", EventType: "llm_call", Properties: map[string]any{"model": "gpt-x", "call": true, "request_id": "req_1"}},
		"txn_1:3": {ID: "usage_2", Feature: "llm_output_tokens", Quantity: "40", EventType: "llm_call", Properties: map[string]any{"model": "gpt-x", "request_id": "req_1"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("recorded\n%v\nwant\n%v", got, want)
	}
	for _, c := range f.calls {
		if c["record_only"] != true || c["actor"] == nil || !reflect.DeepEqual(c["subject"], map[string]any{"type": "organization", "id": "org_acme"}) {
			t.Fatalf("a record-only consume: %v", c)
		}
	}

	// A hold that did land, settled later with the same lines.
	if ids := f.settle(t, "txn_1", callHeld, callSettled); !reflect.DeepEqual(ids, []string{"usage_1", "usage_2"}) {
		t.Fatalf("the settle answered %v, want the recorded events", ids)
	}
	if n := len(f.recorded()); n != 2 {
		t.Fatalf("%d events after the settle, want 2", n)
	}

	// The late write again, as a retry sends it: every line replayed.
	if err := l.Settle(t.Context(), callHeld, callSettled); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.recorded(), want) {
		t.Fatalf("a retry recorded again: %v", f.recorded())
	}
}

// TestLateHoldAndAnExpiry: a hold that did land and expires after the late
// write records only the held lines the call did not record; one that
// expired first is answered, the call's record replayed, never a second
// event.
func TestLateHoldAndAnExpiry(t *testing.T) {
	f := newFakeBilling()
	l := lateFor(t, f, "txn_2")
	if err := l.Settle(t.Context(), callHeld, callSettled); err != nil {
		t.Fatal(err)
	}
	f.expire("txn_2", callHeld)
	got := f.recorded()
	if len(got) != 3 || got["txn_2:1"].Quantity != "900" || got["txn_2:3"].Quantity != "40" || got["txn_2:1"].Estimated || got["txn_2:3"].Estimated {
		t.Fatalf("the expiry recorded a line again: %v", got)
	}
	if e := got["txn_2:2"]; !e.Estimated || e.Quantity != "1" {
		t.Fatalf("the cached line the call left out, at its held quantity: %v", e)
	}

	// Expired before billing answered the late write.
	f.expire("txn_3", callHeld)
	before := len(f.recorded())
	if err := lateFor(t, f, "txn_3").Settle(t.Context(), callHeld, callSettled); err != nil {
		t.Fatal(err)
	}
	if n := len(f.recorded()); n != before {
		t.Fatalf("%d events, want %d: the late write counted twice", n, before)
	}
}

// TestLateConsumeIsTheConsumesEvent: consume mode records under the plain
// transaction id, so a consume that landed is answered, not counted again.
func TestLateConsumeIsTheConsumesEvent(t *testing.T) {
	f := newFakeBilling()
	f.events["txn_4"] = event{ID: "usage_landed", Feature: "ai_credits", Quantity: "12"}
	line := Line{Feature: "ai_credits", Quantity: "12", EventType: "tool_call", Properties: map[string]any{"tool": "pay_invoice"}}
	if err := lateFor(t, f, "txn_4").Consume(t.Context(), line); err != nil {
		t.Fatal(err)
	}
	if got := f.recorded(); len(got) != 1 || got["txn_4"].ID != "usage_landed" {
		t.Fatalf("recorded %v", got)
	}
	if err := lateFor(t, f, "txn_5").Consume(t.Context(), line); err != nil {
		t.Fatal(err)
	}
	want := event{ID: "usage_1", Feature: "ai_credits", Quantity: "12", EventType: "tool_call", Properties: map[string]any{"tool": "pay_invoice"}}
	if got := f.recorded()["txn_5"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("recorded %v, want %v", got, want)
	}
}

// TestLateHoldSendsEveryLineAndRetriesWhatARepeatCouldFix: a 503 ends the
// attempt for the queue to retry; a settle line no held line is left for is
// refused before anything is sent.
func TestLateHoldSendsEveryLineAndRetriesWhatARepeatCouldFix(t *testing.T) {
	f := newFakeBilling()
	l := lateFor(t, f, "txn_6")
	f.down = 1
	err := l.Settle(t.Context(), callHeld, callSettled)
	if !Retryable(err) || len(f.calls) != 1 {
		t.Fatalf("a 503: %v, %d calls", err, len(f.calls))
	}
	if err := l.Settle(t.Context(), callHeld, callSettled); err != nil || len(f.recorded()) != 2 {
		t.Fatalf("the retry: %v, %v", err, f.recorded())
	}

	calls := len(f.calls)
	twice := append(append([]Line{}, callSettled...), Line{Feature: "llm_output_tokens", Quantity: "1"})
	if err := l.Settle(t.Context(), callHeld, twice); err == nil || Retryable(err) || len(f.calls) != calls {
		t.Fatalf("a second output line: %v, %d calls", err, len(f.calls)-calls)
	}
}

// TestNotRecorded is a record-only consume answered allowed false, which
// billing never answers: the usage is not recorded, and that is an error.
func TestNotRecorded(t *testing.T) {
	refusing := roundTrip(func(r *http.Request) *http.Response {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_, _ = rec.WriteString(`{"object":"entitlement_consumption","allowed":false,"reason":"balance_exhausted","replayed":false,"warnings":[],"customer_id":"cus_acme"}`)
		return rec.Result()
	})
	api, err := management.New(management.Config{
		Credential: pontive.SecretKey("pontive_sk_us_test"), ManagementURL: "https://api.us.pontive.com",
		HTTPClient: &http.Client{Transport: refusing}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	l := Late{API: api, Payer: Payer{CustomerID: "cus_acme"}, TransactionID: "txn_7"}
	if err := l.Consume(t.Context(), Line{Feature: "ai_credits"}); !errors.Is(err, ErrNotRecorded) || Retryable(err) {
		t.Fatalf("Consume: %v", err)
	}
}

type roundTrip func(*http.Request) *http.Response

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
	}
	return f(r), nil
}
