package billing

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/pontivehq/pontive-go/resourceserver"
)

// TestConcurrentUse tracks from many goroutines, for principals of several
// organizations, while others flush, check and consume, then closes: every
// event arrives once, billed to its organization's Customer and attributed
// to its principal. Run it with -race.
func TestConcurrentUse(t *testing.T) {
	const (
		workers = 16
		each    = 250
		orgs    = 4
	)
	customers := map[string]string{}
	for o := range orgs {
		customers[fmt.Sprintf("org_%d", o)] = fmt.Sprintf("cus_%d", o)
	}
	f := newFakeAPI(customers)
	seen := &errorsSeen{}
	b := newTestClient(t, f, Config{BatchSize: 37, FlushInterval: 5 * time.Millisecond, OnError: seen.add})
	ctx := context.Background()

	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			p := &resourceserver.Principal{Sub: fmt.Sprintf("user_%d", w), OrgID: fmt.Sprintf("org_%d", w%orgs)}
			usage := b.Usage.FromToken(p)
			for i := range each {
				props := map[string]any{"i": i}
				err := usage.Track(ctx, Event{TransactionID: fmt.Sprintf("txn_%d_%d", w, i), EventType: "llm_completion", Properties: props})
				if err != nil {
					t.Error(err)
					return
				}
				props["i"] = -1 // the caller's map is its own again
				switch i % 50 {
				case 0:
					if err := b.Flush(ctx); err != nil {
						t.Error(err)
					}
				case 25:
					e := b.Entitlements.FromToken(p)
					if _, err := e.Check(ctx, CheckRequest{Feature: "f"}); err != nil {
						t.Error(err)
					}
					if _, err := e.Consume(ctx, ConsumeRequest{Feature: "f", TransactionID: fmt.Sprintf("c_%d_%d", w, i)}); err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
	wg.Wait()
	if err := b.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if errs := seen.all(); len(errs) != 0 {
		t.Fatalf("OnError: %v", errs)
	}

	got := map[string]map[string]any{}
	for _, batch := range f.batches(t) {
		if len(batch) > 37 {
			t.Fatalf("a batch of %d", len(batch))
		}
		for _, e := range batch {
			id := e["transaction_id"].(string)
			if _, dup := got[id]; dup {
				t.Fatalf("%s arrived twice", id)
			}
			got[id] = e
		}
	}
	if len(got) != workers*each {
		t.Fatalf("%d events arrived, want %d", len(got), workers*each)
	}
	for w := range workers {
		for i := range each {
			e := got[fmt.Sprintf("txn_%d_%d", w, i)]
			actor, _ := e["actor"].(map[string]any)
			props, _ := e["properties"].(map[string]any)
			if e["customer_id"] != fmt.Sprintf("cus_%d", w%orgs) || actor["id"] != fmt.Sprintf("user_%d", w) || props["i"] != float64(i) {
				t.Fatalf("txn_%d_%d: %v", w, i, e)
			}
		}
	}
}
