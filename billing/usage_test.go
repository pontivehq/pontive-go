package billing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

func event(i int) Event {
	return Event{TransactionID: fmt.Sprintf("txn_%04d", i), CustomerID: "cus_acme", EventType: "llm_completion"}
}

func batchSizes(t *testing.T, f *fakeAPI) []int {
	t.Helper()
	var sizes []int
	for _, b := range f.batches(t) {
		sizes = append(sizes, len(b))
	}
	return sizes
}

func TestTrackBatchesBy500OrOneSecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(nil)
		b := newTestClient(t, f, Config{})
		for i := range 1203 {
			if err := b.Usage.Track(t.Context(), event(i)); err != nil {
				t.Fatal(err)
			}
		}

		// Two full batches go at once; the rest waits for its second.
		synctest.Wait()
		if got := batchSizes(t, f); !slices.Equal(got, []int{500, 500}) {
			t.Fatalf("at once: %v", got)
		}
		time.Sleep(time.Second - time.Nanosecond)
		synctest.Wait()
		if got := batchSizes(t, f); !slices.Equal(got, []int{500, 500}) {
			t.Fatalf("before the second: %v", got)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if got := batchSizes(t, f); !slices.Equal(got, []int{500, 500, 203}) {
			t.Fatalf("after the second: %v", got)
		}

		events := f.events(t)
		for i, e := range events {
			if e["transaction_id"] != fmt.Sprintf("txn_%04d", i) || e["customer_id"] != "cus_acme" || e["event_type"] != "llm_completion" {
				t.Fatalf("event %d: %v", i, e)
			}
		}
		for _, c := range f.of(routeIngest) {
			if c.header.Get("Authorization") != "Bearer pontive_sk_us_test" {
				t.Fatalf("ingest is called with the key: %v", c.header)
			}
		}
	})
}

func TestTrackHonoursTheConfiguredBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(nil)
		b := newTestClient(t, f, Config{BatchSize: 2, FlushInterval: 50 * time.Millisecond})
		for i := range 5 {
			if err := b.Usage.Track(t.Context(), event(i)); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		if got := batchSizes(t, f); !slices.Equal(got, []int{2, 2}) {
			t.Fatalf("at once: %v", got)
		}
		time.Sleep(50 * time.Millisecond)
		synctest.Wait()
		if got := batchSizes(t, f); !slices.Equal(got, []int{2, 2, 1}) {
			t.Fatalf("after the interval: %v", got)
		}
	})
}

func TestFlushSendsWhatIsPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(nil)
		b := newTestClient(t, f, Config{FlushInterval: time.Hour})
		for i := range 3 {
			if err := b.Usage.Track(t.Context(), event(i)); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		if err := b.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if time.Since(start) != 0 {
			t.Fatalf("Flush waited %v", time.Since(start))
		}
		if got := batchSizes(t, f); !slices.Equal(got, []int{3}) {
			t.Fatalf("flushed: %v", got)
		}
		// Nothing pending: nothing sent.
		if err := b.Flush(t.Context()); err != nil || f.count(routeIngest) != 1 {
			t.Fatalf("an empty flush: %v, %d", err, f.count(routeIngest))
		}
	})
}

func TestCloseSendsWhatIsPendingAndStopsTracking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(nil)
		b := newTestClient(t, f, Config{FlushInterval: time.Hour})
		for i := range 2 {
			if err := b.Usage.Track(t.Context(), event(i)); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := batchSizes(t, f); !slices.Equal(got, []int{2}) {
			t.Fatalf("closed: %v", got)
		}
		if err := b.Usage.Track(t.Context(), event(9)); !errors.Is(err, ErrClosed) {
			t.Fatalf("Track after Close: %v", err)
		}
		if err := b.Flush(t.Context()); err != nil {
			t.Fatalf("Flush after Close: %v", err)
		}
		if err := b.Close(t.Context()); err != nil {
			t.Fatalf("a second Close: %v", err)
		}
		// Checks and consumes still work.
		p := &resourceserver.Principal{Sub: "user_alice", OrgID: "org_acme"}
		if _, err := b.Entitlements.FromToken(p, TokenOptions{CustomerID: "cus_acme"}).Check(t.Context(), CheckRequest{Feature: "f"}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRetriesKeepTheTransactionIDs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(nil)
		f.then(routeIngest,
			status(http.StatusServiceUnavailable, "unavailable", ""),
			status(http.StatusTooManyRequests, "rate_limit_error", "2"),
		)
		seen := &errorsSeen{}
		b := newTestClient(t, f, Config{OnError: seen.add})
		for i := range 3 {
			if err := b.Usage.Track(t.Context(), event(i)); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		if err := b.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		// A backoff from half a second with jitter, then Retry-After's 2s.
		if d := time.Since(start); d < 2375*time.Millisecond || d > 2625*time.Millisecond {
			t.Fatalf("retried after %v", d)
		}

		calls := f.of(routeIngest)
		if len(calls) != 3 {
			t.Fatalf("%d attempts, want 3", len(calls))
		}
		for _, c := range calls[1:] {
			if !bytes.Equal(c.body, calls[0].body) {
				t.Fatalf("a retry changed the batch:\n%s\n%s", calls[0].body, c.body)
			}
			if key := c.header.Get("X-Idempotency-Key"); key == "" || key != calls[0].header.Get("X-Idempotency-Key") {
				t.Fatalf("a retry changed the idempotency key: %q", key)
			}
		}
		if errs := seen.all(); len(errs) != 0 {
			t.Fatalf("OnError: %v", errs)
		}
	})
}

func TestBackoff(t *testing.T) {
	h := func(v string) http.Header { return http.Header{"Retry-After": []string{v}} }
	if d := backoff(0, h("3")); d != 3*time.Second {
		t.Fatalf("Retry-After 3: %v", d)
	}
	if d := backoff(0, h("0.5")); d != 500*time.Millisecond {
		t.Fatalf("Retry-After 0.5: %v", d)
	}
	if d := backoff(0, h("600")); d != maxRetryWait {
		t.Fatalf("a long Retry-After is capped: %v", d)
	}
	if d := backoff(0, h(time.Now().Add(-time.Minute).UTC().Format(http.TimeFormat))); d != 0 {
		t.Fatalf("a past date: %v", d)
	}
	if d := backoff(0, h(time.Now().Add(time.Hour).UTC().Format(http.TimeFormat))); d != maxRetryWait {
		t.Fatalf("a far date is capped: %v", d)
	}
	for attempt, want := range []float64{0.5, 1, 2, 4, 8, 8} {
		d := backoff(attempt, nil).Seconds()
		if d < want*0.75 || d > want*1.25 {
			t.Fatalf("attempt %d: %v, want about %vs", attempt, d, want)
		}
	}
}

func TestADeliveryThatKeepsFailingIsReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(nil)
		for range 3 {
			f.then(routeIngest, status(http.StatusInternalServerError, "internal_error", "1"))
		}
		seen := &errorsSeen{}
		b := newTestClient(t, f, Config{MaxRetries: 2, OnError: seen.add})
		for i := range 2 {
			if err := b.Usage.Track(t.Context(), event(i)); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := f.count(routeIngest); n != 3 {
			t.Fatalf("%d attempts, want 3", n)
		}
		errs := seen.all()
		var de *DeliveryError
		if len(errs) != 1 || !errors.As(errs[0], &de) || !errors.Is(errs[0], management.ErrServer) {
			t.Fatalf("OnError: %v", errs)
		}
		if len(de.Events) != 2 || de.Events[0].TransactionID != "txn_0000" || de.Events[1].CustomerID != "cus_acme" {
			t.Fatalf("the undelivered events: %+v", de.Events)
		}
	})
}

func TestARefusedBatchIsNotRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(nil)
		f.then(routeIngest, status(http.StatusForbidden, "permission_denied", ""))
		seen := &errorsSeen{}
		b := newTestClient(t, f, Config{OnError: seen.add})
		if err := b.Usage.Track(t.Context(), event(0)); err != nil {
			t.Fatal(err)
		}
		if err := b.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := f.count(routeIngest); n != 1 {
			t.Fatalf("%d attempts, want 1", n)
		}
		if errs := seen.all(); len(errs) != 1 || !errors.Is(errs[0], management.ErrForbidden) {
			t.Fatalf("OnError: %v", errs)
		}
	})
}

func TestRejectedEventsReachOnErrorAndWarningsAreLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(nil)
		f.then(routeIngest, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusAccepted, map[string]any{
				"object": "ingest_result", "accepted": 1, "duplicates": 1, "rejected": 1,
				"results": []any{
					map[string]any{"index": 0, "status": "accepted", "id": "usage_1", "warnings": []any{map[string]any{"code": "invalid_actor", "property": "actor"}}},
					map[string]any{"index": 1, "status": "rejected", "code": "customer_not_found", "message": "no such Customer"},
					map[string]any{"index": 2, "status": "duplicate", "id": "usage_0"},
					map[string]any{"index": 9, "status": "rejected", "code": "out_of_range"},
				},
			})
		})
		seen := &errorsSeen{}
		var logs bytes.Buffer
		b := newTestClient(t, f, Config{OnError: seen.add, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
		for i := range 3 {
			if err := b.Usage.Track(t.Context(), event(i)); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		errs := seen.all()
		var re *RejectedError
		if len(errs) != 1 || !errors.As(errs[0], &re) {
			t.Fatalf("OnError: %v", errs)
		}
		if re.Code != "customer_not_found" || re.Event.TransactionID != "txn_0001" || re.Message != "no such Customer" {
			t.Fatalf("rejected: %+v", re)
		}
		if !strings.Contains(logs.String(), "invalid_actor") || !strings.Contains(logs.String(), "txn_0000") {
			t.Fatalf("the warning was not logged: %s", logs.String())
		}
	})
}

func TestCloseAbandonsWhatOutlastsItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(nil)
		for range 11 {
			f.then(routeIngest, status(http.StatusServiceUnavailable, "unavailable", "30"))
		}
		seen := &errorsSeen{}
		b := newTestClient(t, f, Config{MaxRetries: 10, OnError: seen.add})
		if err := b.Usage.Track(t.Context(), event(0)); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		if err := b.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Close: %v", err)
		}
		if d := time.Since(start); d != 5*time.Second {
			t.Fatalf("Close waited %v", d)
		}
		errs := seen.all()
		var de *DeliveryError
		if len(errs) != 1 || !errors.As(errs[0], &de) || len(de.Events) != 1 || !errors.Is(de, context.Canceled) {
			t.Fatalf("OnError: %v", errs)
		}
	})
}

func TestTrackRefusesWhenTooManyWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(nil)
		release := make(chan struct{})
		f.then(routeIngest, func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			writeJSON(w, http.StatusAccepted, map[string]any{"object": "ingest_result", "results": []any{}})
		})
		b := newTestClient(t, f, Config{BatchSize: 1, MaxPending: 2})
		if err := b.Usage.Track(t.Context(), event(0)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait() // the first is being sent, and held
		for i := 1; i <= 2; i++ {
			if err := b.Usage.Track(t.Context(), event(i)); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.Usage.Track(t.Context(), event(3)); !errors.Is(err, ErrQueueFull) {
			t.Fatalf("the third waiting: %v", err)
		}
		close(release)
		if err := b.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		var ids []any
		for _, e := range f.events(t) {
			ids = append(ids, e["transaction_id"])
		}
		if !slices.Equal(ids, []any{"txn_0000", "txn_0001", "txn_0002"}) {
			t.Fatalf("sent: %v", ids)
		}
	})
}

func TestTrackStampsTheTimeItIsCalled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		b := newTestClient(t, f, Config{})
		called := time.Now()
		if err := b.Usage.Track(t.Context(), event(0)); err != nil {
			t.Fatal(err)
		}
		when := time.Date(2026, 12, 15, 9, 41, 7, 0, time.FixedZone("AEDT", 11*3600))
		ev := event(1)
		ev.Timestamp = when
		if err := b.Usage.Track(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
		p := &resourceserver.Principal{Sub: "user_alice", OrgID: "org_acme"}
		if err := b.Usage.FromToken(p).Track(t.Context(), Event{TransactionID: "txn_2", EventType: "llm_completion"}); err != nil {
			t.Fatal(err)
		}
		if err := b.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		events := f.events(t)
		want := []string{called.UTC().Format(time.RFC3339Nano), "2026-12-14T22:41:07Z", called.UTC().Format(time.RFC3339Nano)}
		for i, e := range events {
			if e["timestamp"] != want[i] {
				t.Fatalf("event %d: timestamp %v, want %s", i, e["timestamp"], want[i])
			}
		}
	})
}

func TestTrackSendsThePropertiesAsTracked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(nil)
		b := newTestClient(t, f, Config{})
		props := map[string]any{"model": "gpt-5", "input_tokens": 1830}
		ev := event(0)
		ev.Properties = props
		if err := b.Usage.Track(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
		props["model"] = "changed after Track"
		if err := b.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		got := f.events(t)[0]["properties"].(map[string]any)
		if got["model"] != "gpt-5" || got["input_tokens"] != float64(1830) {
			t.Fatalf("properties: %v", got)
		}
	})
}

func TestTrackAssertsAnAttribution(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(nil)
		b := newTestClient(t, f, Config{})
		ev := event(0)
		ev.Attribution = Attribution{
			Actor:      &Actor{Type: ActorExternal, ID: "customer-42"},
			OnBehalfOf: &ActorRef{Type: ActorExternal, ID: "person-7"},
		}
		if err := b.Usage.Track(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
		if err := b.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		e := f.events(t)[0]
		actor, _ := e["actor"].(map[string]any)
		obo, _ := e["on_behalf_of"].(map[string]any)
		if actor["type"] != "external" || actor["id"] != "customer-42" || actor["instance"] != nil || obo["id"] != "person-7" {
			t.Fatalf("sent: %v", e)
		}
		if _, ok := e["via"]; ok {
			t.Fatalf("an unset via was sent: %v", e)
		}
	})
}

func TestTrackRefusesWhatWouldNeverBeSent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		b := newTestClient(t, f, Config{})
		p := &resourceserver.Principal{Sub: "user_alice", OrgID: "org_acme"}
		valid := Event{TransactionID: "txn_1", EventType: "llm_completion"}
		with := func(change func(*Event)) Event { e := valid; change(&e); return e }

		for name, track := range map[string]func() error{
			"no transaction id": func() error {
				return b.Usage.FromToken(p).Track(t.Context(), with(func(e *Event) { e.TransactionID = "" }))
			},
			"a transaction id too long": func() error {
				return b.Usage.FromToken(p).Track(t.Context(), with(func(e *Event) { e.TransactionID = strings.Repeat("x", 129) }))
			},
			"a transaction id not printable": func() error {
				return b.Usage.FromToken(p).Track(t.Context(), with(func(e *Event) { e.TransactionID = "txn\n1" }))
			},
			"no event type": func() error {
				return b.Usage.FromToken(p).Track(t.Context(), with(func(e *Event) { e.EventType = "" }))
			},
			"a Customer beside FromToken": func() error {
				return b.Usage.FromToken(p).Track(t.Context(), with(func(e *Event) { e.CustomerID = "cus_x" }))
			},
			"an attribution beside FromToken": func() error {
				return b.Usage.FromToken(p).Track(t.Context(), with(func(e *Event) { e.Attribution.ThirdPartyClientID = "app_x" }))
			},
			"a property that cannot be encoded": func() error {
				return b.Usage.FromToken(p).Track(t.Context(), with(func(e *Event) { e.Properties = map[string]any{"n": math.NaN()} }))
			},
			"no Customer": func() error {
				return b.Usage.Track(t.Context(), valid)
			},
		} {
			if err := track(); !errors.Is(err, ErrInvalidRequest) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if err := b.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := f.count(routeIngest); n != 0 {
			t.Fatalf("%d batches sent", n)
		}
		// The event is checked before its Customer is looked up.
		if n := f.count(routeLookup); n != 0 {
			t.Fatalf("%d lookups", n)
		}
	})
}

func TestNewRefusesABadConfig(t *testing.T) {
	f := newFakeAPI(nil)
	mc, err := management.New(management.Config{ManagementURL: "https://api.us.pontive.com", Credential: managementKey, HTTPClient: &http.Client{Transport: f}})
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]Config{
		"a batch over 500":      {Management: mc, BatchSize: 501},
		"a negative batch":      {Management: mc, BatchSize: -1},
		"a negative interval":   {Management: mc, FlushInterval: -time.Second},
		"a negative queue":      {Management: mc, MaxPending: -1},
		"a negative cache life": {Management: mc, CustomerTTL: -time.Second},
	} {
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}

	t.Setenv("PONTIVE_SECRET_KEY", "")
	if _, err := New(Config{}); !errors.Is(err, ErrInvalidConfig) || !errors.Is(err, management.ErrInvalidConfig) {
		t.Fatalf("no credential: %v", err)
	}
	t.Setenv("PONTIVE_SECRET_KEY", "pontive_sk_us_test")
	b, err := New(Config{Logger: quiet()})
	if err != nil {
		t.Fatalf("from the environment: %v", err)
	}
	if err := b.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}
