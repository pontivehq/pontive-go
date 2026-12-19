package transactions

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/pontivehq/pontive-go/resourceserver"
)

// behindBearer is h with the principal RequireBearer would have verified.
func behindBearer(p *resourceserver.Principal, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(resourceserver.WithPrincipal(r.Context(), p)))
	})
}

func serve(h http.Handler) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/invoices/res_inv42/pay", strings.NewReader("{}")))
	return w
}

func TestConsumeMiddleware(t *testing.T) {
	f := newFakeAPI()
	c := newTestClient(t, f, nil)
	ran := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ran++
		d := DecisionFrom(r.Context())
		if d == nil || !d.Allowed {
			t.Errorf("the handler's decision: %+v", d)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mw := c.ConsumeMiddleware(func(r *http.Request) (ConsumeRequest, error) {
		if r.Header.Get("Idempotency-Key") == "" {
			return ConsumeRequest{}, errors.New("an Idempotency-Key is required")
		}
		req := pay()
		req.TransactionID = r.Header.Get("Idempotency-Key")
		return req, nil
	})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/invoices/res_inv42/pay", nil)
	r.Header.Set("Idempotency-Key", "txn_9")
	behindBearer(alice, mw(handler)).ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || ran != 1 || f.of(routeDecide)[0].decoded(t)["transaction_id"] != "txn_9" {
		t.Fatalf("an allowed call: %d, ran %d", w.Code, ran)
	}

	// No transaction id: 400, nothing asked.
	if w := serve(behindBearer(alice, mw(handler))); w.Code != http.StatusBadRequest || ran != 1 || len(f.of(routeDecide)) != 1 {
		t.Fatalf("a request build refused: %d", w.Code)
	}
	// No RequireBearer before it: 500, nothing asked.
	if w := serve(mw(handler)); w.Code != http.StatusInternalServerError || len(f.of(routeDecide)) != 1 {
		t.Fatalf("without a principal: %d", w.Code)
	}

	// A refusal by the entitlement: 402, the handler never runs.
	f.then(routeDecide, decision(map[string]any{
		"refused_by": "entitlement", "reason": "balance_exhausted",
		"entitlement": map[string]any{"object": "entitlement_consumption", "allowed": false, "reason": "balance_exhausted", "replayed": false, "warnings": []any{}},
	}))
	w = httptest.NewRecorder()
	behindBearer(alice, mw(handler)).ServeHTTP(w, r)
	if w.Code != http.StatusPaymentRequired || ran != 1 || !strings.Contains(w.Body.String(), `"code":"balance_exhausted"`) {
		t.Fatalf("an entitlement refusal: %d %s, ran %d", w.Code, w.Body, ran)
	}
}

// A request that cannot be decided as sent is answered in the same words
// whatever made it so: what did is logged, never in the answer.
func TestMiddlewareLogsWhyARequestCannotBeDecided(t *testing.T) {
	c := newTestClient(t, newFakeAPI(), nil)
	var logged bytes.Buffer
	c.logger = slog.New(slog.NewTextHandler(&logged, nil))
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { t.Error("the handler ran") })
	consume := c.ConsumeMiddleware(func(*http.Request) (ConsumeRequest, error) {
		return ConsumeRequest{}, errors.New("no invoice id in row 7 of the ledger")
	})
	hold := c.HoldMiddleware(func(*http.Request) (HoldRequest, error) {
		return HoldRequest{}, errors.New("no invoice id in row 7 of the ledger")
	})
	for name, mw := range map[string]func(http.Handler) http.Handler{"consume": consume, "hold": hold} {
		logged.Reset()
		w := serve(behindBearer(alice, mw(handler)))
		if w.Code != http.StatusBadRequest || w.Body.String() != `{"error":{"code":"invalid_request","message":"The call could not be decided as sent."}}`+"\n" {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if !strings.Contains(logged.String(), "no invoice id in row 7 of the ledger") {
			t.Errorf("%s: the error is not logged: %s", name, logged.String())
		}
	}
}

func TestHoldMiddlewareSettlesWhatTheHandlerReportsOrReleases(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI()
		f.then(routeDecide, heldReply(nil), heldReply(nil), heldReply(nil), heldReply(nil))
		seen := &errorsSeen{}
		c := newTestClient(t, f, seen)
		mw := c.HoldMiddleware(func(*http.Request) (HoldRequest, error) { return generate(), nil })

		// The handler settles what the call used.
		w := serve(behindBearer(alice, mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := HoldFrom(r.Context())
			if h == nil || DecisionFrom(r.Context()) != h.Decision {
				t.Error("the handler has no hold")
				return
			}
			if err := h.Settle(SettleLine{Feature: "llm_output_tokens", Quantity: "412"}); err != nil {
				t.Error(err)
			}
		}))))
		_ = c.Flush(t.Context())
		if w.Code != http.StatusOK || len(f.of(routeSettleHold1)) != 1 || !strings.Contains(string(f.of(routeSettleHold1)[0].body), `"412"`) {
			t.Fatalf("a reported settle: %d, %d settles", w.Code, len(f.of(routeSettleHold1)))
		}

		// It fails before acting: released.
		serve(behindBearer(alice, mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "upstream failed", http.StatusBadGateway)
		}))))
		_ = c.Flush(t.Context())
		if n := len(f.of(routeReleaseHold1)); n != 1 {
			t.Fatalf("a failed handler: %d releases", n)
		}

		// It succeeds and reports nothing: settled at the held lines.
		serve(behindBearer(alice, mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))))
		_ = c.Flush(t.Context())
		settles := f.of(routeSettleHold1)
		if len(settles) != 2 || !strings.Contains(string(settles[1].body), `"quantity":"2000"`) {
			t.Fatalf("an unreported call: %d settles", len(settles))
		}

		// It panics: released, and the panic goes on.
		func() {
			defer func() {
				if recover() == nil {
					t.Error("the panic was swallowed")
				}
			}()
			serve(behindBearer(alice, mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))))
		}()
		_ = c.Flush(t.Context())
		if n := len(f.of(routeReleaseHold1)); n != 2 {
			t.Fatalf("a panicking handler: %d releases", n)
		}
		if errs := seen.all(); len(errs) != 0 {
			t.Fatalf("background failures: %v", errs)
		}
	})
}

// pontive-spec 58 §12 finding 1: a route's call is its method and path
// template, its arguments its path parameters and query, and a transaction
// id billing will not replay is a 422 with the code.
func TestMiddlewareNamesTheRouteAndAnswersTheReplayRefusals(t *testing.T) {
	f := newFakeAPI()
	c := newTestClient(t, f, nil)
	ran := 0
	mw := c.ConsumeMiddleware(func(r *http.Request) (ConsumeRequest, error) {
		req := pay()
		req.Call = Call{}
		req.TransactionID = r.Header.Get("Idempotency-Key")
		return req, nil
	})
	mux := http.NewServeMux()
	mux.Handle("POST api.acme.test/invoices/{id}/pay", behindBearer(alice, mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ran++
		w.WriteHeader(http.StatusNoContent)
	}))))
	send := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "http://api.acme.test/invoices/res_inv42/pay?notify=ap&notify=cfo", nil)
		r.Header.Set("Idempotency-Key", "txn_9")
		mux.ServeHTTP(w, r)
		return w
	}

	if w := send(); w.Code != http.StatusNoContent || ran != 1 {
		t.Fatalf("an allowed call: %d, ran %d", w.Code, ran)
	}
	want, err := Call{Name: "POST /invoices/{id}/pay", Arguments: map[string]any{
		"path": map[string]any{"id": "res_inv42"}, "query": map[string]any{"notify": []any{"ap", "cfo"}},
	}}.Digest()
	if err != nil {
		t.Fatal(err)
	}
	body := f.of(routeDecide)[0].decoded(t)
	if body["call_digest"] != want || body["audience"] != alice.Audience {
		t.Fatalf("the decision sent call_digest %v and audience %v, want %s and %s", body["call_digest"], body["audience"], want, alice.Audience)
	}

	for _, code := range []string{"idempotency_key_reused", "idempotency_key_exhausted"} {
		f.then(routeDecide, apiError(http.StatusUnprocessableEntity, code, ""))
		if w := send(); w.Code != http.StatusUnprocessableEntity || ran != 1 || !strings.Contains(w.Body.String(), `"code":"`+code+`"`) {
			t.Fatalf("%s: %d %s, ran %d", code, w.Code, w.Body, ran)
		}
	}
}

func TestHoldMiddlewareNamesTheRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI()
		f.then(routeDecide, heldReply(nil))
		c := newTestClient(t, f, nil)
		mw := c.HoldMiddleware(func(*http.Request) (HoldRequest, error) {
			req := generate()
			req.Call.Name = ""
			req.Call.Arguments = map[string]any{"path": map[string]any{"id": "res_r1"}, "query": map[string]any{}, "body": map[string]any{"pages": 3}}
			return req, nil
		})
		mux := http.NewServeMux()
		mux.Handle("POST /reports/{id}/generate", behindBearer(alice, mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))))
		mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/reports/res_r1/generate", nil))
		_ = c.Flush(t.Context())
		want, _ := Call{Name: "POST /reports/{id}/generate", Arguments: map[string]any{
			"path": map[string]any{"id": "res_r1"}, "query": map[string]any{}, "body": map[string]any{"pages": 3},
		}}.Digest()
		if got := f.of(routeDecide)[0].decoded(t)["call_digest"]; got != want {
			t.Fatalf("call_digest %v, want the route's name with build's arguments, %s", got, want)
		}
	})
}
