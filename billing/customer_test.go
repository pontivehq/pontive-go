package billing

import (
	"errors"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

var alice = &resourceserver.Principal{Sub: "user_alice", Kind: resourceserver.KindUser, OrgID: "org_acme"}

func TestTheLookupIsCachedForItsTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		b := newTestClient(t, f, Config{})
		usage := b.Usage.FromToken(alice)
		for range 3 {
			if id, err := usage.Customer(t.Context()); err != nil || id != "cus_acme" {
				t.Fatalf("Customer: %q, %v", id, err)
			}
		}
		// Shared with the entitlements, and with any principal of the organization.
		bob := &resourceserver.Principal{Sub: "user_bob", OrgID: "org_acme"}
		if _, err := b.Entitlements.FromToken(bob).Customer(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := f.count(routeLookup); n != 1 {
			t.Fatalf("%d lookups, want 1", n)
		}
		lookup := f.of(routeLookup)[0]
		if lookup.query.Get("subject_type") != "organization" || lookup.query.Get("subject_id") != "org_acme" {
			t.Fatalf("the lookup: %v", lookup.query)
		}

		time.Sleep(DefaultCustomerTTL - time.Nanosecond)
		if _, err := usage.Customer(t.Context()); err != nil || f.count(routeLookup) != 1 {
			t.Fatalf("within the TTL: %v, %d lookups", err, f.count(routeLookup))
		}
		time.Sleep(time.Nanosecond)
		if _, err := usage.Customer(t.Context()); err != nil || f.count(routeLookup) != 2 {
			t.Fatalf("after the TTL: %v, %d lookups", err, f.count(routeLookup))
		}
	})
}

func TestConcurrentLookupsShareOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		release := make(chan struct{})
		f.then(routeLookup, func(w http.ResponseWriter, r *http.Request) {
			<-release
			writeJSON(w, http.StatusOK, map[string]any{"object": "entitlement_customer", "customer_id": "cus_acme", "status": "active"})
		})
		b := newTestClient(t, f, Config{})

		var wg sync.WaitGroup
		ids := make([]string, 20)
		errs := make([]error, 20)
		for i := range ids {
			wg.Go(func() { ids[i], errs[i] = b.Usage.FromToken(alice).Customer(t.Context()) })
		}
		synctest.Wait() // every caller waits on the one lookup
		close(release)
		wg.Wait()
		for i := range ids {
			if errs[i] != nil || ids[i] != "cus_acme" {
				t.Fatalf("caller %d: %q, %v", i, ids[i], errs[i])
			}
		}
		if n := f.count(routeLookup); n != 1 {
			t.Fatalf("%d lookups, want 1", n)
		}
	})
}

func TestNoCustomerIsUnresolvedAndNotCached(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{})
		b := newTestClient(t, f, Config{})
		err := b.Usage.FromToken(alice).Track(t.Context(), Event{TransactionID: "txn_1", EventType: "llm_completion"})
		if !errors.Is(err, ErrCustomerUnresolved) || !errors.Is(err, management.ErrNotFound) {
			t.Fatalf("customer_not_found: %v", err)
		}
		// A consume names the organization, which billing finds no Customer for.
		if _, err := b.Entitlements.FromToken(alice).Consume(t.Context(), ConsumeRequest{Feature: "f", TransactionID: "txn_2"}); !errors.Is(err, ErrCustomerUnresolved) || !errors.Is(err, management.ErrNotFound) {
			t.Fatalf("Consume: %v", err)
		}
		if err := b.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if f.count(routeIngest) != 0 || f.count(routeConsume) != 1 {
			t.Fatalf("for no Customer: %d events sent, %d consumes asked", f.count(routeIngest), f.count(routeConsume))
		}

		// The vendor creates the Customer: the next call finds it.
		f.mu.Lock()
		f.customers["org_acme"] = "cus_new"
		f.mu.Unlock()
		if id, err := b.Usage.FromToken(alice).Customer(t.Context()); err != nil || id != "cus_new" {
			t.Fatalf("once created: %q, %v", id, err)
		}
		if n := f.count(routeLookup); n != 2 {
			t.Fatalf("%d lookups, want 2: the consume looks nothing up", n)
		}
	})
}

func TestNoOrganizationIsUnresolvedWithoutALookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		b := newTestClient(t, f, Config{})
		agent := &resourceserver.Principal{Sub: "agt_research", Kind: resourceserver.KindAgent}
		if _, err := b.Usage.FromToken(agent).Customer(t.Context()); !errors.Is(err, ErrCustomerUnresolved) {
			t.Fatalf("no org_id: %v", err)
		}
		if _, err := b.Usage.FromToken(nil).Customer(t.Context()); !errors.Is(err, ErrCustomerUnresolved) {
			t.Fatalf("no principal: %v", err)
		}
		if id, err := b.Usage.FromToken(nil, TokenOptions{CustomerID: "cus_x"}).Customer(t.Context()); err != nil || id != "cus_x" {
			t.Fatalf("no principal, a Customer named: %q, %v", id, err)
		}
		e := b.Entitlements.FromToken(agent)
		if _, err := e.Check(t.Context(), CheckRequest{Feature: "f"}); !errors.Is(err, ErrCustomerUnresolved) {
			t.Fatalf("Check, no org_id: %v", err)
		}
		if _, err := e.Consume(t.Context(), ConsumeRequest{Feature: "f", TransactionID: "txn_1"}); !errors.Is(err, ErrCustomerUnresolved) {
			t.Fatalf("Consume, no org_id: %v", err)
		}
		if n := f.count(routeLookup) + f.count(routeCheck) + f.count(routeConsume); n != 0 {
			t.Fatalf("%d calls for a token outside any organization", n)
		}
	})
}

func TestALookupThatFailsIsNotUnresolved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		f.then(routeLookup,
			status(http.StatusServiceUnavailable, "unavailable", "1"),
			status(http.StatusForbidden, "permission_denied", ""),
			status(http.StatusNotFound, "route_not_found", ""),
		)
		b := newTestClient(t, f, Config{MaxRetries: 1})
		usage := b.Usage.FromToken(alice)

		// A 503, retried: still a 403, which no retry fixes.
		_, err := usage.Customer(t.Context())
		if errors.Is(err, ErrCustomerUnresolved) || !errors.Is(err, management.ErrForbidden) {
			t.Fatalf("a refused key: %v", err)
		}
		// A 404 that is not customer_not_found.
		_, err = usage.Customer(t.Context())
		if errors.Is(err, ErrCustomerUnresolved) || !errors.Is(err, management.ErrNotFound) {
			t.Fatalf("another 404: %v", err)
		}
		// Then the lookup works, and is cached.
		if id, err := usage.Customer(t.Context()); err != nil || id != "cus_acme" {
			t.Fatalf("recovered: %q, %v", id, err)
		}
		if n := f.count(routeLookup); n != 4 {
			t.Fatalf("%d lookups, want 4", n)
		}
	})
}
