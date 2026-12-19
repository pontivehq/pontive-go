package transactions

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pontivehq/pontive-go/management"
)

// A consume-mode call let through while billing does not answer is a late
// write from its decision until billing records it.
func TestPendingLateWritesCountsAConsumeUntilBillingRecordsIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI()
		f.then(routeDecide, raw(http.StatusOK, allowedConsumeReply), entitlementUnavailable, entitlementUnavailable)
		f.then(routeConsume, apiError(http.StatusServiceUnavailable, "unavailable", "4"), apiError(http.StatusServiceUnavailable, "unavailable", "4"))
		seen := &errorsSeen{}
		c := newTestClient(t, f, seen)
		if _, err := c.RequireAndConsume(t.Context(), alice, pay()); err != nil || c.PendingLateWrites() != 0 {
			t.Fatalf("an answered decision: %v, %d pending", err, c.PendingLateWrites())
		}
		for want := 1; want <= 2; want++ {
			d, err := c.RequireAndConsume(t.Context(), alice, pay())
			if err != nil || !d.Unavailable {
				t.Fatalf("on_unavailable allow: %v", err)
			}
			if n := c.PendingLateWrites(); n != want {
				t.Fatalf("%d pending once the decision returned, want %d", n, want)
			}
		}
		synctest.Wait()
		if n := c.PendingLateWrites(); n != 2 {
			t.Fatalf("%d pending while billing answers 503, want 2", n)
		}
		if err := c.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n, sent := c.PendingLateWrites(), len(f.of(routeConsume)); n != 0 || sent != 4 {
			t.Fatalf("%d pending after Flush, %d consumes sent", n, sent)
		}
		if errs := seen.all(); len(errs) != 0 {
			t.Fatalf("background failures: %v", errs)
		}
	})
}

// A late write given up leaves the count before OnError hears of it: one
// billing refuses, and one made after Close.
func TestPendingLateWritesDropsAWriteGivenUpBeforeItIsReported(t *testing.T) {
	f := newFakeAPI()
	f.then(routeDecide, raw(http.StatusOK, allowedConsumeReply), entitlementUnavailable, entitlementUnavailable)
	f.then(routeConsume, apiError(http.StatusUnprocessableEntity, "quantity_invalid", ""))
	var c *Client
	var mu sync.Mutex
	var reported []error
	var pendingWhenReported []int
	mc, err := management.New(management.Config{
		Credential: managementKey, ManagementURL: "https://api.us.pontive.com", HTTPClient: &http.Client{Transport: f}, Logger: quiet(),
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err = New(Config{Management: mc, Logger: quiet(), OnError: func(err error) {
		mu.Lock()
		defer mu.Unlock()
		reported = append(reported, err)
		pendingWhenReported = append(pendingWhenReported, c.PendingLateWrites())
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.RequireAndConsume(t.Context(), alice, pay()); err != nil {
		t.Fatal(err)
	}
	if d, err := c.RequireAndConsume(t.Context(), alice, pay()); err != nil || !d.Unavailable {
		t.Fatalf("on_unavailable allow: %v", err)
	}
	if err := c.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if d, err := c.RequireAndConsume(t.Context(), alice, pay()); err != nil || !d.Unavailable {
		t.Fatalf("on_unavailable allow after Close: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	var refused, closed *BackgroundError
	if len(reported) != 2 || !errors.As(reported[0], &refused) || refused.Op != OpConsume || !errors.Is(refused, management.ErrUnprocessable) ||
		!errors.As(reported[1], &closed) || closed.Op != OpConsume || !errors.Is(closed, ErrClosed) {
		t.Fatalf("reported %v", reported)
	}
	if pendingWhenReported[0] != 0 || pendingWhenReported[1] != 0 || c.PendingLateWrites() != 0 {
		t.Fatalf("pending when reported %v, now %d", pendingWhenReported, c.PendingLateWrites())
	}
}

// A hold let through is a late write from its Settle, one for all its
// lines; its Release writes no usage, and a write after Close is given up
// at once.
func TestPendingLateWritesCountsASettleAndNeverARelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI()
		f.then(routeDecide, heldReply(map[string]string{"llm_input_tokens": "allow", "llm_output_tokens": "allow"}),
			entitlementUnavailable, entitlementUnavailable, entitlementUnavailable)
		f.then(routeConsume, apiError(http.StatusServiceUnavailable, "unavailable", "30"))
		seen := &errorsSeen{}
		c := newTestClient(t, f, seen)
		if _, err := c.RequireAndHold(t.Context(), alice, generate()); err != nil {
			t.Fatal(err)
		}
		h, err := c.RequireAndHold(t.Context(), alice, generate())
		if err != nil || !h.Decision.Unavailable || c.PendingLateWrites() != 0 {
			t.Fatalf("a hold let through: %v, %d pending before its Settle", err, c.PendingLateWrites())
		}
		if err := h.Settle(SettleLine{Feature: "llm_input_tokens", Quantity: "900"}, SettleLine{Feature: "llm_output_tokens", Quantity: "40"}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if n := c.PendingLateWrites(); n != 1 {
			t.Fatalf("%d pending after a Settle of two lines, want 1", n)
		}
		released, err := c.RequireAndHold(t.Context(), alice, generate())
		if err != nil || !released.Decision.Unavailable {
			t.Fatalf("a hold let through: %v", err)
		}
		if err := released.Release(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if n := c.PendingLateWrites(); n != 1 {
			t.Fatalf("%d pending after a Release, want 1", n)
		}

		// Close gives up what is still retrying, and what comes after it.
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		if err := c.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Close: %v", err)
		}
		if n := c.PendingLateWrites(); n != 0 {
			t.Fatalf("%d pending after Close gave up", n)
		}
		f.then(routeDecide, entitlementUnavailable)
		late, err := c.RequireAndHold(t.Context(), alice, generate())
		if err != nil || !late.Decision.Unavailable {
			t.Fatalf("a hold let through after Close: %v", err)
		}
		if err := late.Settle(SettleLine{Feature: "llm_input_tokens", Quantity: "1"}); !errors.Is(err, ErrClosed) || c.PendingLateWrites() != 0 {
			t.Fatalf("a Settle after Close: %v, %d pending", err, c.PendingLateWrites())
		}
		var be *BackgroundError
		errs := seen.all()
		if len(errs) != 1 || !errors.As(errs[0], &be) || be.Op != OpSettle || !errors.Is(errs[0], management.ErrServer) {
			t.Fatalf("reported %v", errs)
		}
	})
}
