package billing

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

func TestConsumeRetriesConsumeBusyAfterRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		f.then(routeConsume, status(http.StatusTooManyRequests, "consume_busy", "1"))
		b := newTestClient(t, f, Config{})
		start := time.Now()
		res, err := b.Entitlements.FromToken(alice).Consume(t.Context(), ConsumeRequest{Feature: "ai_credits", Quantity: "12", TransactionID: "txn_1"})
		if err != nil || !res.Allowed {
			t.Fatalf("Consume: %+v, %v", res, err)
		}
		if d := time.Since(start); d != time.Second {
			t.Fatalf("retried after %v, want Retry-After's 1s", d)
		}
		calls := f.of(routeConsume)
		if len(calls) != 2 || !bytes.Equal(calls[0].body, calls[1].body) {
			t.Fatalf("the retry changed the consume: %d calls", len(calls))
		}
		body := decoded(t, calls[:1])
		if body["transaction_id"] != "txn_1" || body["quantity"] != "12" || body["feature"] != "ai_credits" || body["customer_id"] != "cus_acme" {
			t.Fatalf("consume: %v", body)
		}
	})
}

func TestConsumeGivesUpWhenBusyPastTheRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		f.then(routeConsume, status(http.StatusTooManyRequests, "consume_busy", "1"), status(http.StatusTooManyRequests, "consume_busy", "1"))
		b := newTestClient(t, f, Config{MaxRetries: 1})
		_, err := b.Entitlements.FromToken(alice).Consume(t.Context(), ConsumeRequest{Feature: "ai_credits", TransactionID: "txn_1"})
		var apiErr *management.APIError
		if !errors.As(err, &apiErr) || !errors.Is(err, management.ErrConsumeBusy) || !errors.Is(err, management.ErrRateLimited) {
			t.Fatalf("Consume: %v", err)
		}
		if d, ok := apiErr.RetryAfter(); !ok || d != time.Second {
			t.Fatalf("RetryAfter: %v %v", d, ok)
		}
		if n := f.count(routeConsume); n != 2 {
			t.Fatalf("%d attempts, want 2", n)
		}
	})
}

func TestConsumeIsNotRetriedOnARefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		f.then(routeConsume, status(http.StatusUnprocessableEntity, "schema_mismatch", ""))
		b := newTestClient(t, f, Config{})
		_, err := b.Entitlements.FromToken(alice).Consume(t.Context(), ConsumeRequest{Feature: "ai_credits", TransactionID: "txn_1"})
		if !errors.Is(err, management.ErrUnprocessable) || f.count(routeConsume) != 1 {
			t.Fatalf("Consume: %v, %d attempts", err, f.count(routeConsume))
		}
	})
}

func TestCheckAndConsumeAnswerWarnings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		warnings := []any{map[string]any{"code": "invalid_actor", "property": "actor.instance"}}
		f.then(routeCheck, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"object": "entitlement_check", "allowed": true, "value": "100", "warnings": warnings})
		})
		f.then(routeConsume, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"object": "entitlement_consumption", "allowed": false, "reason": "allowance_exhausted", "warnings": warnings})
		})
		b := newTestClient(t, f, Config{})
		agent := &resourceserver.Principal{Sub: "agt_research", Kind: resourceserver.KindAgent, AgentInstance: "pod/7f3", OrgID: "org_acme"}
		e := b.Entitlements.FromToken(agent)

		check, err := e.Check(t.Context(), CheckRequest{Feature: "ai_credits", Quantity: "0.5"})
		if err != nil || !check.Allowed || len(check.Warnings) != 1 || check.Warnings[0].Code != "invalid_actor" || check.Warnings[0].Property != "actor.instance" {
			t.Fatalf("Check: %+v, %v", check, err)
		}
		consume, err := e.Consume(t.Context(), ConsumeRequest{
			Feature: "ai_credits", TransactionID: "txn_1", EventType: "llm_completion",
			Properties: map[string]any{"model": "gpt-5"},
		})
		if err != nil || consume.Allowed || deref(consume.Reason) != "allowance_exhausted" || len(consume.Warnings) != 1 {
			t.Fatalf("a denial is an answer, not an error: %+v, %v", consume, err)
		}

		checkBody := decoded(t, f.of(routeCheck))
		if checkBody["quantity"] != "0.5" || checkBody["customer_id"] != "cus_acme" {
			t.Fatalf("check: %v", checkBody)
		}
		consumeBody := decoded(t, f.of(routeConsume))
		props, _ := consumeBody["properties"].(map[string]any)
		if consumeBody["event_type"] != "llm_completion" || props["model"] != "gpt-5" {
			t.Fatalf("consume: %v", consumeBody)
		}
		if _, ok := consumeBody["quantity"]; ok {
			t.Fatalf("an unset quantity was sent: %v", consumeBody)
		}
		for _, body := range []map[string]any{checkBody, consumeBody} {
			actor, _ := body["actor"].(map[string]any)
			if actor["type"] != "agent" || actor["id"] != "agt_research" || actor["instance"] != "pod/7f3" {
				t.Fatalf("actor: %v", body["actor"])
			}
		}
	})
}

// pontive-spec 39, Actor limits, Decision: an actor limit's denial names the
// limit that refused, read with ActorLimitReached.
func TestAnActorLimitsDenialNamesTheLimitThatRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		refused := map[string]any{
			"actor_limit_id": "alim_01", "source": "customer", "counts": nil, "allowance": "100", "used": "96",
			"target":  map[string]any{"type": "actor", "actor_type": "agent", "actor_id": "agt_research", "per": nil},
			"measure": map[string]any{"feature": "ai_credits", "pricing_unit": nil},
		}
		f.then(routeCheck, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"object": "entitlement_check", "allowed": false, "value": "1000", "reason": "actor_limit_reached", "limit": refused, "warnings": []any{}})
		})
		f.then(routeConsume, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"object": "entitlement_consumption", "allowed": false, "value": "1000", "reason": "actor_limit_reached", "limit": refused, "event_id": nil, "replayed": false, "warnings": []any{}})
		})
		b := newTestClient(t, f, Config{})
		delegated := &resourceserver.Principal{Sub: "user_alice", Kind: resourceserver.KindUser, OrgID: "org_acme", Actor: &resourceserver.Actor{Sub: "agt_research"}}
		e := b.Entitlements.FromToken(delegated)
		check, err := e.Check(t.Context(), CheckRequest{Feature: "ai_credits", Quantity: "5"})
		if err != nil || check.Allowed || deref(check.Reason) != management.ReasonActorLimitReached {
			t.Fatalf("Check: %+v, %v", check, err)
		}
		if l := check.ActorLimitReached(); l == nil || l.ActorLimitID != "alim_01" || l.Source != "customer" || deref(l.Used) != "96" || deref(l.Target.ActorID) != "agt_research" {
			t.Fatalf("check's limit: %+v", l)
		}
		consume, err := e.Consume(t.Context(), ConsumeRequest{Feature: "ai_credits", Quantity: "5", TransactionID: "txn_1"})
		if err != nil || consume.Allowed {
			t.Fatalf("Consume: %+v, %v", consume, err)
		}
		if l := consume.ActorLimitReached(); l == nil || l.Allowance != "100" || consume.MeteredLimit() != nil {
			t.Fatalf("consume's limit: %+v", l)
		}
	})
}

func TestEntitlementsRefuseWhatWouldNeverBeSent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
		b := newTestClient(t, f, Config{})
		e := b.Entitlements.FromToken(alice)
		if _, err := e.Check(t.Context(), CheckRequest{}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("a check with no feature: %v", err)
		}
		for name, req := range map[string]ConsumeRequest{
			"no feature":                        {TransactionID: "txn_1"},
			"no transaction id":                 {Feature: "ai_credits"},
			"a property that cannot be encoded": {Feature: "ai_credits", TransactionID: "txn_1", Properties: map[string]any{"n": math.Inf(1)}},
		} {
			if _, err := e.Consume(t.Context(), req); !errors.Is(err, ErrInvalidRequest) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if n := f.count(routeLookup) + f.count(routeCheck) + f.count(routeConsume); n != 0 {
			t.Fatalf("%d calls", n)
		}
	})
}

func TestTheAttributionIsTheTokens(t *testing.T) {
	relayed := &resourceserver.Principal{
		Sub: "user_alice", OrgID: "org_acme",
		Actor:            &resourceserver.Actor{Sub: "sa_backend", Kind: resourceserver.KindServiceAccount},
		ThirdPartyClient: &resourceserver.ThirdPartyClient{ID: "app_mcpclient", Origin: resourceserver.OriginCIMD},
	}
	want := Attribution{
		Actor:              &Actor{Type: ActorUser, ID: "user_alice"},
		ThirdPartyClientID: "app_mcpclient",
		Via:                &ActorRef{Type: ActorServiceAccount, ID: "sa_backend"},
	}
	f := newFakeAPI(nil)
	b := newTestClient(t, f, Config{})
	for name, got := range map[string]Attribution{
		"usage":        b.Usage.FromToken(relayed).Attribution(),
		"entitlements": b.Entitlements.FromToken(relayed).Attribution(),
	} {
		a, _ := json.Marshal(got)
		w, _ := json.Marshal(want)
		if !bytes.Equal(a, w) {
			t.Fatalf("%s: %s, want %s", name, a, w)
		}
	}
}
