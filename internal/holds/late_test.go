package holds

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/management"
)

// fakeBilling is billing-svc 1.68.0's usage events and holds as its
// record-only consume, a hold's settle, its expiry and its release by
// transaction id treat them (internal/service/entitlements/holds_settle.go
// and consume.go): one event per transaction id per Customer. A record-only
// consume stores its event or answers the one stored, replayed. A settle
// gives each line the first held line of its feature not yet taken, n its
// place from 1, and stores the line's event under {transaction_id}:{n}
// unless one is stored, on conflict do nothing; an expiry does so for every
// held line at its held quantity, marked estimated. A line of zero stores
// nothing. A release records nothing and closes a held hold; one already
// settled or expired is hold_closed, and none is hold_not_found.
type fakeBilling struct {
	mu     sync.Mutex
	events map[string]event     // transaction id → event
	holds  map[string]*fakeHold // transaction id → the hold that landed
	next   int
	fail   map[int]int // the nth call, from 1 → the status it answers
	calls  []seenCall
}

type seenCall struct {
	path string
	body map[string]any
}

type fakeHold struct {
	held   []Line
	status string
}

type event struct {
	ID         string
	Feature    string
	Quantity   string
	EventType  string
	Properties map[string]any
	Estimated  bool
}

func newFakeBilling() *fakeBilling {
	return &fakeBilling{events: map[string]event{}, holds: map[string]*fakeHold{}, fail: map[int]int{}}
}

func (f *fakeBilling) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	f.mu.Lock()
	defer f.mu.Unlock()
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	f.calls = append(f.calls, seenCall{path: r.URL.Path, body: body})
	refuse := func(status int, code string) {
		rec.WriteHeader(status)
		_, _ = rec.WriteString(`{"error":{"type":"error","code":"` + code + `","message":"` + code + `"}}`)
	}
	tid := str(body["transaction_id"])
	switch {
	case f.fail[len(f.calls)] >= 500:
		refuse(f.fail[len(f.calls)], "unavailable")
	case f.fail[len(f.calls)] != 0:
		refuse(f.fail[len(f.calls)], "field_invalid_format")
	case r.URL.Path == "/v1/entitlements/consume" && body["record_only"] == true:
		props, _ := body["properties"].(map[string]any)
		id, replayed := f.store(tid, event{
			Feature: str(body["feature"]), Quantity: str(body["quantity"]), EventType: str(body["event_type"]), Properties: props,
		})
		out, _ := json.Marshal(map[string]any{
			"object": "entitlement_consumption", "allowed": true, "reason": nil, "value": nil, "limit": nil,
			"event_id": id, "replayed": replayed, "warnings": []any{}, "explanation": nil, "on_unavailable": "allow", "customer_id": "cus_acme",
		})
		_, _ = rec.Write(out)
	case r.URL.Path == "/v1/entitlements/holds/release":
		h, ok := f.holds[tid]
		switch {
		case !ok:
			refuse(http.StatusNotFound, "hold_not_found")
		case h.status == "held" || h.status == "released":
			h.status = "released"
			_, _ = rec.WriteString(`{"object":"hold","id":"hold_1","status":"released"}`)
		default:
			refuse(http.StatusConflict, "hold_closed")
		}
	default:
		refuse(http.StatusNotFound, "route_not_found")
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

// land is a hold that billing made while its answer was lost.
func (f *fakeBilling) land(txid string, held []Line) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.holds[txid] = &fakeHold{held: held, status: "held"}
}

// status is the hold's status: held, settled, expired or released.
func (f *fakeBilling) status(txid string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.holds[txid].status
}

// settle settles a held hold, as billing-svc's SettleHold does, and answers
// its event ids; a hold not held records nothing.
func (f *fakeBilling) settle(t *testing.T, txid string, lines []Line) []string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.holds[txid]
	if h == nil || h.status != "held" {
		return nil
	}
	h.status = "settled"
	taken := make([]bool, len(h.held))
	var ids []string
	for _, l := range lines {
		n := -1
		for i, held := range h.held {
			if !taken[i] && held.Feature == l.Feature {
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
		props := merged(h.held[n].Properties, l.Properties)
		id, _ := f.store(txid+":"+strconv.Itoa(n+1), event{Feature: l.Feature, Quantity: l.Quantity, EventType: h.held[n].EventType, Properties: props})
		ids = append(ids, id)
	}
	return ids
}

// expire expires a held hold at its held quantities, marked estimated, as
// billing-svc's expiry does; a hold not held records nothing.
func (f *fakeBilling) expire(txid string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.holds[txid]
	if h == nil || h.status != "held" {
		return
	}
	h.status = "expired"
	for i, held := range h.held {
		if zero(held.Quantity) {
			continue
		}
		f.store(txid+":"+strconv.Itoa(i+1), event{Feature: held.Feature, Quantity: held.Quantity, EventType: held.EventType, Properties: held.Properties, Estimated: true})
	}
}

// recorded is the events stored, by transaction id.
func (f *fakeBilling) recorded() map[string]event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.events)
}

// sent are the calls' paths with their transaction ids, in order.
func (f *fakeBilling) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, c.path+" "+str(c.body["transaction_id"]))
	}
	return out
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

// settleLate plans the late write and sends it once.
func settleLate(t *testing.T, l Late, held, settled []Line) error {
	t.Helper()
	w, err := l.Settle(held, settled)
	if err != nil {
		t.Fatal(err)
	}
	return w.Attempt(t.Context())
}

// The hold the call would have made: line 1 carries the call marker.
var callHeld = []Line{
	{Feature: "llm_input_tokens", Quantity: "1200", EventType: "llm_call", Properties: map[string]any{"model": "gpt-x", "call": true}},
	{Feature: "llm_cached_input_tokens", Quantity: "1", EventType: "llm_call", Properties: map[string]any{"model": "gpt-x"}},
	{Feature: "llm_output_tokens", Quantity: "800", EventType: "llm_call", Properties: map[string]any{"model": "gpt-x"}},
}

// What the call used: no cached input, so that line is left out.
var callSettled = []Line{
	{Feature: "llm_input_tokens", Quantity: "900", Properties: map[string]any{"request_id": "req_1"}},
	{Feature: "llm_output_tokens", Quantity: "40", Properties: map[string]any{"request_id": "req_1"}},
}

// TestLateHoldRecordsWhatASettleWould: each settle line is recorded under
// the id, event type and properties billing's settle gives it, the call
// marker on one event, and the release by transaction id that follows finds
// no hold, which is nothing to release.
func TestLateHoldRecordsWhatASettleWould(t *testing.T) {
	f := newFakeBilling()
	if err := settleLate(t, lateFor(t, f, "txn_1"), callHeld, callSettled); err != nil {
		t.Fatal(err)
	}
	want := map[string]event{
		"txn_1:1": {ID: "usage_1", Feature: "llm_input_tokens", Quantity: "900", EventType: "llm_call", Properties: map[string]any{"model": "gpt-x", "call": true, "request_id": "req_1"}},
		"txn_1:3": {ID: "usage_2", Feature: "llm_output_tokens", Quantity: "40", EventType: "llm_call", Properties: map[string]any{"model": "gpt-x", "request_id": "req_1"}},
	}
	if got := f.recorded(); !reflect.DeepEqual(got, want) {
		t.Fatalf("recorded\n%v\nwant\n%v", got, want)
	}
	wantSent := []string{"/v1/entitlements/consume txn_1:1", "/v1/entitlements/consume txn_1:3", "/v1/entitlements/holds/release txn_1"}
	if got := f.sent(); !reflect.DeepEqual(got, wantSent) {
		t.Fatalf("sent %v, want %v", got, wantSent)
	}
	for _, c := range f.calls {
		if !reflect.DeepEqual(c.body["subject"], map[string]any{"type": "organization", "id": "org_acme"}) {
			t.Fatalf("a call without the payer: %v", c.body)
		}
		if c.path == "/v1/entitlements/consume" && (c.body["record_only"] != true || c.body["actor"] == nil) {
			t.Fatalf("a record-only consume: %v", c.body)
		}
	}
}

// TestLateHoldReleasesAHoldThatLanded: a hold that landed while its answer
// was lost is released once every line is recorded, so its expiry records
// nothing more: not the cached input line the call left out at its held
// amount, nor, for an input line of zero held at the full estimate with
// the call marker, that estimate and a second marker.
func TestLateHoldReleasesAHoldThatLanded(t *testing.T) {
	f := newFakeBilling()
	f.land("txn_2", callHeld)
	if err := settleLate(t, lateFor(t, f, "txn_2"), callHeld, callSettled); err != nil {
		t.Fatal(err)
	}
	f.expire("txn_2")
	if got := f.recorded(); len(got) != 2 || got["txn_2:1"].Quantity != "900" || got["txn_2:3"].Quantity != "40" {
		t.Fatalf("recorded %v", got)
	}
	if s := f.status("txn_2"); s != "released" {
		t.Fatalf("the hold is %s", s)
	}

	f.land("txn_3", callHeld)
	settled := []Line{
		{Feature: "llm_input_tokens", Quantity: "0"},
		{Feature: "llm_cached_input_tokens", Quantity: "700", Properties: map[string]any{"call": true}},
		{Feature: "llm_output_tokens", Quantity: "40"},
	}
	if err := settleLate(t, lateFor(t, f, "txn_3"), callHeld, settled); err != nil {
		t.Fatal(err)
	}
	f.expire("txn_3")
	marked := 0
	for tid, e := range f.recorded() {
		if !strings.HasPrefix(tid, "txn_3:") {
			continue
		}
		if tid == "txn_3:1" || e.Estimated {
			t.Fatalf("recorded %s %v", tid, e)
		}
		if e.Properties["call"] == true {
			marked++
		}
	}
	if marked != 1 {
		t.Fatalf("%d events carry the call marker, want 1", marked)
	}
}

// TestLateHoldAfterASettleOrAnExpiry: a hold that was settled or expired
// before billing answered the late write recorded its lines; the late write
// is answered those events, replayed, never a second one, and the release
// finds the hold closed, which is nothing to release.
func TestLateHoldAfterASettleOrAnExpiry(t *testing.T) {
	f := newFakeBilling()
	f.land("txn_4", callHeld)
	f.expire("txn_4")
	f.land("txn_5", callHeld)
	f.settle(t, "txn_5", callSettled)
	before := f.recorded()
	for _, tid := range []string{"txn_4", "txn_5"} {
		if err := settleLate(t, lateFor(t, f, tid), callHeld, callSettled); err != nil {
			t.Fatalf("the late write of %s: %v", tid, err)
		}
	}
	if got := f.recorded(); !reflect.DeepEqual(got, before) {
		t.Fatalf("recorded %v, want %v: the late write counted twice", got, before)
	}
}

// TestLateConsumeIsTheConsumesEvent: consume mode records under the plain
// transaction id, so a consume that landed is answered, not counted again,
// and releases nothing.
func TestLateConsumeIsTheConsumesEvent(t *testing.T) {
	f := newFakeBilling()
	f.events["txn_6"] = event{ID: "usage_landed", Feature: "ai_credits", Quantity: "12"}
	line := Line{Feature: "ai_credits", Quantity: "12", EventType: "tool_call", Properties: map[string]any{"tool": "pay_invoice"}}
	if err := lateFor(t, f, "txn_6").Consume(t.Context(), line); err != nil {
		t.Fatal(err)
	}
	if got := f.recorded(); len(got) != 1 || got["txn_6"].ID != "usage_landed" {
		t.Fatalf("recorded %v", got)
	}
	if err := lateFor(t, f, "txn_7").Consume(t.Context(), line); err != nil {
		t.Fatal(err)
	}
	want := event{ID: "usage_1", Feature: "ai_credits", Quantity: "12", EventType: "tool_call", Properties: map[string]any{"tool": "pay_invoice"}}
	if got := f.recorded()["txn_7"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("recorded %v, want %v", got, want)
	}
	if got := f.sent(); !reflect.DeepEqual(got, []string{"/v1/entitlements/consume txn_6", "/v1/entitlements/consume txn_7"}) {
		t.Fatalf("sent %v", got)
	}
}

// TestLateHoldRetriesOnlyWhatIsLeft: a failure a repeat could fix ends the
// attempt; the retry sends the lines not yet recorded, then the release,
// and a release that failed is sent again without the lines.
func TestLateHoldRetriesOnlyWhatIsLeft(t *testing.T) {
	f := newFakeBilling()
	f.land("txn_8", callHeld)
	f.fail[2] = http.StatusServiceUnavailable
	f.fail[4] = http.StatusBadGateway
	w, err := lateFor(t, f, "txn_8").Settle(callHeld, callSettled)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i, retry := range []bool{true, true, false} {
		err := w.Attempt(ctx)
		if retry && (err == nil || !Retryable(err)) || !retry && err != nil {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	want := []string{
		"/v1/entitlements/consume txn_8:1", "/v1/entitlements/consume txn_8:3", // the 503
		"/v1/entitlements/consume txn_8:3", "/v1/entitlements/holds/release txn_8", // the 502
		"/v1/entitlements/holds/release txn_8",
	}
	if got := f.sent(); !reflect.DeepEqual(got, want) {
		t.Fatalf("sent\n%v\nwant\n%v", got, want)
	}
	if len(f.recorded()) != 2 || f.status("txn_8") != "released" {
		t.Fatalf("recorded %v, the hold %s", f.recorded(), f.status("txn_8"))
	}
	if err := w.Attempt(ctx); err != nil || len(f.calls) != len(want) {
		t.Fatalf("an attempt after it ended: %v, %d calls", err, len(f.calls))
	}
}

// TestLateHoldRefusedLineLeavesTheHold: a line billing refuses is reported
// once the others are recorded, is not sent again, and the hold that may
// have landed is left to expire, the backstop.
func TestLateHoldRefusedLineLeavesTheHold(t *testing.T) {
	f := newFakeBilling()
	f.land("txn_9", callHeld)
	f.fail[1] = http.StatusUnprocessableEntity
	w, err := lateFor(t, f, "txn_9").Settle(callHeld, callSettled)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		err := w.Attempt(t.Context())
		if !errors.Is(err, management.ErrUnprocessable) || Retryable(err) {
			t.Fatalf("a refused line: %v", err)
		}
	}
	want := []string{"/v1/entitlements/consume txn_9:1", "/v1/entitlements/consume txn_9:3"}
	if got := f.sent(); !reflect.DeepEqual(got, want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
	if s := f.status("txn_9"); s != "held" {
		t.Fatalf("the hold is %s", s)
	}
}

// TestLateHoldLinesInvalid: a settle line the hold has none left for is
// refused as billing's settle refuses it, before anything is sent.
func TestLateHoldLinesInvalid(t *testing.T) {
	f := newFakeBilling()
	for _, settled := range [][]Line{
		append(append([]Line{}, callSettled...), Line{Feature: "llm_output_tokens", Quantity: "1"}),
		{{Feature: "ai_requests", Quantity: "1"}},
	} {
		if _, err := lateFor(t, f, "txn_10").Settle(callHeld, settled); !errors.Is(err, ErrHoldLinesInvalid) {
			t.Fatalf("Settle: %v", err)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("%d calls", len(f.calls))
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
	l := Late{API: api, Payer: Payer{CustomerID: "cus_acme"}, TransactionID: "txn_11"}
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
