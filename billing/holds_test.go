package billing

import (
	"errors"
	"net/http"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

const (
	routeSettle1  = routeHoldPrefix + "hold_1/settle"
	routeRelease1 = routeHoldPrefix + "hold_1/release"
)

// llmHold is a call's worst case: estimated input and the output at its
// maximum.
func llmHold(txid string) HoldRequest {
	props := map[string]any{"provider": "openai", "model": "gpt-x"}
	return HoldRequest{
		Lines: []HoldLine{
			{Feature: "llm_input_tokens", Quantity: "1200", EventType: "llm_call", Properties: props, Estimated: true},
			{Feature: "llm_output_tokens", Quantity: "800", EventType: "llm_call", Properties: props},
		},
		TransactionID:  txid,
		TTL:            2 * time.Minute,
		EstimateMargin: "0.5",
	}
}

func TestAHoldIsSentAsBillingTakesItAndSettledInTheBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		b := newTestClient(t, f, Config{})
		agent := &resourceserver.Principal{Sub: "user_alice", Kind: resourceserver.KindUser, OrgID: "org_acme", Actor: &resourceserver.Actor{Sub: "agt_research"}}
		h, err := b.Entitlements.FromToken(agent).Hold(t.Context(), llmHold("txn_1"))
		if err != nil || !h.Allowed || h.ID != "hold_1" || h.Status != "held" || h.Unavailable || h.Closed() {
			t.Fatalf("Hold: %+v, %v", h, err)
		}
		if want := time.Date(2000, 1, 1, 0, 10, 0, 0, time.UTC); !h.ExpiresAt.Equal(want) {
			t.Fatalf("ExpiresAt %v", h.ExpiresAt)
		}
		body := decoded(t, f.of(routeHold))
		lines, _ := body["lines"].([]any)
		first, _ := lines[0].(map[string]any)
		second, _ := lines[1].(map[string]any)
		switch {
		case !paidBy(body, "org_acme"), body["transaction_id"] != "txn_1", body["ttl"] != 120.0, body["estimate_margin"] != "0.5":
			t.Fatalf("hold: %v", body)
		case len(lines) != 2, first["estimated"] != true, first["quantity"] != "1200", first["event_type"] != "llm_call", second["estimated"] != nil:
			t.Fatalf("lines: %v", lines)
		case body["actor"] == nil || body["on_behalf_of"] == nil:
			t.Fatalf("the hold is not attributed as the token: %v", body)
		}

		if err := h.Settle(SettleLine{Feature: "llm_input_tokens", Quantity: "1043", Properties: map[string]any{"request_id": "req_1"}},
			SettleLine{Feature: "llm_output_tokens", Quantity: "312"}); err != nil {
			t.Fatal(err)
		}
		if !h.Closed() || h.Done() == nil {
			t.Fatal("a settled hold is not closed")
		}
		<-h.Done()
		settle := decoded(t, f.of(routeSettle1))
		want := map[string]any{"lines": []any{
			map[string]any{"feature": "llm_input_tokens", "quantity": "1043", "properties": map[string]any{"request_id": "req_1"}},
			map[string]any{"feature": "llm_output_tokens", "quantity": "312"},
		}}
		if !reflect.DeepEqual(settle, want) {
			t.Fatalf("settle: %v", settle)
		}
		if err := h.Release(); !errors.Is(err, ErrHoldClosed) {
			t.Fatalf("a release after the settle: %v", err)
		}
	})
}

func TestARefusedHoldIsAnAnswerAndHoldsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		f.then(routeHold, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{
				"object": "entitlement_hold", "allowed": false, "reason": "balance_exhausted", "feature": "llm_input_tokens",
				"limit":          map[string]any{"type": "metered", "feature": "llm_input_tokens", "has_access": true, "limit": "1000", "used": "990", "remaining": "10"},
				"on_unavailable": map[string]string{"llm_input_tokens": "deny", "llm_output_tokens": "deny"},
				"warnings":       []any{},
			})
		})
		b := newTestClient(t, f, Config{})
		h, err := b.Entitlements.FromToken(alice).Hold(t.Context(), llmHold("txn_1"))
		if err != nil || h.Allowed || h.Reason != management.ReasonBalanceExhausted || h.Feature != "llm_input_tokens" || h.ID != "" || !h.Closed() {
			t.Fatalf("Hold: %+v, %v", h, err)
		}
		if m := h.MeteredLimit(); m == nil || h.ActorLimitReached() != nil {
			t.Fatalf("limits: %+v %+v", m, h.ActorLimitReached())
		}
		if err := h.Release(); !errors.Is(err, ErrHoldClosed) {
			t.Fatalf("Release of a refusal: %v", err)
		}
		if err := h.SettleHeld(); !errors.Is(err, ErrInvalidRequest) && !errors.Is(err, ErrHoldClosed) {
			t.Fatalf("SettleHeld of a refusal: %v", err)
		}
	})
}

func TestAReleaseIsSentByTheHoldsID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		b := newTestClient(t, f, Config{})
		h, err := b.Entitlements.FromToken(alice).Hold(t.Context(), llmHold("txn_1"))
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Release(); err != nil {
			t.Fatal(err)
		}
		if err := h.Settle(SettleLine{Feature: "llm_input_tokens", Quantity: "1"}); !errors.Is(err, ErrHoldClosed) {
			t.Fatalf("a settle after the release: %v", err)
		}
		if err := b.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := f.count(routeRelease1); n != 1 {
			t.Fatalf("%d releases", n)
		}
	})
}

func TestASettleIsRetriedUntilBillingAnswersAndAFailureReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		f.then(routeSettle1, status(http.StatusServiceUnavailable, "unavailable", ""), status(http.StatusBadGateway, "bad_gateway", ""))
		var seen errorsSeen
		b := newTestClient(t, f, Config{OnError: seen.add})
		ents := b.Entitlements.FromToken(alice)
		h, err := ents.Hold(t.Context(), llmHold("txn_1"))
		if err != nil {
			t.Fatal(err)
		}
		if err := h.SettleHeld(); err != nil {
			t.Fatal(err)
		}
		<-h.Done()
		if n := f.count(routeSettle1); n != 3 || len(seen.all()) != 0 {
			t.Fatalf("%d settles, errors %v", n, seen.all())
		}
		if body := decoded(t, f.of(routeSettle1)[2:]); len(body["lines"].([]any)) != 2 {
			t.Fatalf("SettleHeld: %v", body)
		}

		// Billing refuses the settle: reported, not retried.
		f.then(routeSettle1, status(http.StatusConflict, "hold_closed", ""))
		h, err = ents.Hold(t.Context(), llmHold("txn_2"))
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Settle(SettleLine{Feature: "llm_output_tokens", Quantity: "3"}); err != nil {
			t.Fatal(err)
		}
		<-h.Done()
		var holdErr *HoldError
		if errs := seen.all(); len(errs) != 1 || !errors.As(errs[0], &holdErr) || holdErr.Op != OpSettle || holdErr.HoldID != "hold_1" || holdErr.TransactionID != "txn_2" {
			t.Fatalf("reported: %v", errs)
		}
		if n := f.count(routeSettle1); n != 4 {
			t.Fatalf("%d settles", n)
		}
	})
}

func TestAHoldBillingDidNotAnswerFollowsOnUnavailableAsLastSeen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		down := status(http.StatusServiceUnavailable, "unavailable", "")
		b := newTestClient(t, f, Config{MaxRetries: 1})
		ents := b.Entitlements.FromToken(alice)

		// Never seen: refused.
		f.then(routeHold, down, down)
		_, err := ents.Hold(t.Context(), llmHold("txn_1"))
		var unavailable *UnavailableError
		if !errors.As(err, &unavailable) || !errors.Is(err, ErrUnavailable) || unavailable.Feature != "llm_input_tokens" || unavailable.OnUnavailable != "" {
			t.Fatalf("Hold, never seen: %v", err)
		}

		// Seen allow on every line: the call goes ahead, recorded once
		// billing answers by a record-only consume per line, under the id a
		// settle would give the line's event.
		if _, err := ents.Hold(t.Context(), llmHold("txn_2")); err != nil {
			t.Fatal(err)
		}
		f.then(routeHold, down, down)
		h, err := ents.Hold(t.Context(), llmHold("txn_3"))
		if err != nil || !h.Allowed || !h.Unavailable || h.ID != "" || h.Closed() {
			t.Fatalf("Hold, seen allow: %+v, %v", h, err)
		}
		holds := f.count(routeHold)
		if err := h.Settle(SettleLine{Feature: "llm_input_tokens", Quantity: "900", Properties: map[string]any{"call": true}}, SettleLine{Feature: "llm_output_tokens", Quantity: "40"}); err != nil {
			t.Fatal(err)
		}
		<-h.Done()
		if n := f.count(routeHold) - holds; n != 0 || f.count(routeSettle1) != 0 {
			t.Fatalf("%d late holds, %d settles", n, f.count(routeSettle1))
		}
		late := f.of(routeConsume)
		if len(late) != 2 {
			t.Fatalf("%d record-only consumes", len(late))
		}
		attributed := func(m map[string]any) map[string]any {
			m["subject"] = map[string]any{"type": "organization", "id": "org_acme"}
			m["actor"] = map[string]any{"type": "user", "id": "user_alice"}
			m["record_only"], m["event_type"] = true, "llm_call"
			return m
		}
		for i, want := range []map[string]any{
			attributed(map[string]any{"transaction_id": "txn_3:1", "feature": "llm_input_tokens", "quantity": "900", "properties": map[string]any{"provider": "openai", "model": "gpt-x", "call": true}}),
			attributed(map[string]any{"transaction_id": "txn_3:2", "feature": "llm_output_tokens", "quantity": "40", "properties": map[string]any{"provider": "openai", "model": "gpt-x"}}),
		} {
			if got := decoded(t, late[i:i+1]); !reflect.DeepEqual(got, want) {
				t.Fatalf("record-only consume %d\n%v\nwant\n%v", i+1, got, want)
			}
		}
		// Every line recorded, the hold a lost answer may have left is
		// released by the transaction id.
		if rel := f.of(routeReleaseByTransaction); len(rel) != 1 || !reflect.DeepEqual(decoded(t, rel), map[string]any{
			"subject": map[string]any{"type": "organization", "id": "org_acme"}, "transaction_id": "txn_3",
		}) {
			t.Fatalf("releases by transaction: %v", rel)
		}

		// A deny seen since refuses again.
		f.then(routeHold, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{
				"object": "entitlement_hold", "allowed": false, "reason": "balance_exhausted", "feature": "llm_input_tokens",
				"on_unavailable": map[string]string{"llm_input_tokens": "allow", "llm_output_tokens": "deny"}, "warnings": []any{},
			})
		}, down, down)
		if h, err := ents.Hold(t.Context(), llmHold("txn_4")); err != nil || h.Allowed {
			t.Fatalf("Hold: %+v, %v", h, err)
		}
		_, err = ents.Hold(t.Context(), llmHold("txn_5"))
		if !errors.As(err, &unavailable) || unavailable.Feature != "llm_output_tokens" || unavailable.OnUnavailable != "deny" {
			t.Fatalf("Hold, seen deny: %v", err)
		}
	})
}

func TestAHoldMadeWhileBillingWasDownIsReleasedByItsTransaction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		f.then(routeReleaseByTransaction, status(http.StatusNotFound, "hold_not_found", ""))
		var seen errorsSeen
		b := newTestClient(t, f, Config{MaxRetries: -1, OnError: seen.add})
		ents := b.Entitlements.FromToken(alice)
		if _, err := ents.Hold(t.Context(), llmHold("txn_1")); err != nil {
			t.Fatal(err)
		}
		f.then(routeHold, status(http.StatusInternalServerError, "internal", ""))
		h, err := ents.Hold(t.Context(), llmHold("txn_2"))
		if err != nil || !h.Unavailable {
			t.Fatalf("Hold: %+v, %v", h, err)
		}
		if err := h.Release(); err != nil {
			t.Fatal(err)
		}
		<-h.Done()
		done, err := ents.ReleaseHold("txn_3")
		if err != nil {
			t.Fatal(err)
		}
		<-done
		calls := f.of(routeReleaseByTransaction)
		if len(calls) != 2 || len(seen.all()) != 0 {
			t.Fatalf("%d releases, errors %v", len(calls), seen.all())
		}
		body := decoded(t, calls[1:])
		if body["transaction_id"] != "txn_3" || !paidBy(body, "org_acme") {
			t.Fatalf("release: %v", body)
		}
	})
}

func TestHoldsRefuseWhatBillingWould(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		b := newTestClient(t, f, Config{})
		ents := b.Entitlements.FromToken(alice)
		for name, req := range map[string]HoldRequest{
			"no lines":       {TransactionID: "txn_1"},
			"eleven lines":   {TransactionID: "txn_1", Lines: make([]HoldLine, 11)},
			"no quantity":    {TransactionID: "txn_1", Lines: []HoldLine{{Feature: "f"}}},
			"no transaction": {Lines: []HoldLine{{Feature: "f", Quantity: "1"}}},
			"ttl too short":  {TransactionID: "txn_1", TTL: time.Second, Lines: []HoldLine{{Feature: "f", Quantity: "1"}}},
			"ttl too long":   {TransactionID: "txn_1", TTL: 2 * time.Hour, Lines: []HoldLine{{Feature: "f", Quantity: "1"}}},
			"ttl fractional": {TransactionID: "txn_1", TTL: 90500 * time.Millisecond, Lines: []HoldLine{{Feature: "f", Quantity: "1"}}},
		} {
			if _, err := ents.Hold(t.Context(), req); !errors.Is(err, ErrInvalidRequest) {
				t.Errorf("%s: %v", name, err)
			}
		}
		h, err := ents.Hold(t.Context(), llmHold("txn_1"))
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Settle(SettleLine{Feature: "llm_cached_input_tokens", Quantity: "1"}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("a settle of a feature not held: %v", err)
		}
		if err := h.Settle(); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("an empty settle: %v", err)
		}
		if h.Closed() || f.count(routeHold) != 1 {
			t.Fatal("a refused settle closed the hold")
		}
		if err := b.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := h.Release(); !errors.Is(err, ErrClosed) {
			t.Fatalf("a release after Close: %v", err)
		}
	})
}
