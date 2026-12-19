package transactions_test

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/pontivehq/pontive-go/resourceserver"
	"github.com/pontivehq/pontive-go/transactions"
)

// Decide a paid call: may the verified caller pay the invoice, has a person
// approved it where a rule asks for that, and is there credit to spend, in
// one request.
func ExampleClient_RequireAndConsume() {
	d, err := transactions.New(transactions.Config{}) // PONTIVE_SECRET_KEY: a secret key with the decision role
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = d.Close(ctx) // sends the pending settles and releases
	}()

	handler := func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		_, err := d.RequireAndConsume(r.Context(), resourceserver.PrincipalFrom(r.Context()), transactions.ConsumeRequest{
			Permission:    "invoice_pay",
			Resource:      transactions.Resource{Type: "invoice", ID: id},
			Feature:       "ai_credits",
			Quantity:      "12",
			TransactionID: r.Header.Get("Idempotency-Key"),
			Approval: &transactions.Approval{
				Summary: "Pay invoice " + id,
				Details: map[string]any{"invoice": id, "amount": 2500, "currency": "AUD"},
			},
			Scopes: []string{"invoices:pay"},
		})
		var limit *transactions.EntitlementRefusedError
		if errors.As(err, &limit) && limit.ActorLimitReached() != nil {
			log.Printf("an actor limit refused: %s", limit.ActorLimitReached().ActorLimitID)
		}
		if err != nil {
			transactions.WriteError(w, err) // 403, 402, 422, 429 or 503
			return
		}
		w.WriteHeader(http.StatusNoContent) // allowed and paid: act
	}
	_ = handler
}

// Hold a model call's worst case before it runs, then settle what it used.
func ExampleClient_RequireAndHold() {
	d, err := transactions.New(transactions.Config{})
	if err != nil {
		log.Fatal(err)
	}

	handler := func(w http.ResponseWriter, r *http.Request) {
		h, err := d.RequireAndHold(r.Context(), resourceserver.PrincipalFrom(r.Context()), transactions.HoldRequest{
			Permission: "report_generate",
			Resource:   transactions.Resource{Type: "report", ID: r.PathValue("id")},
			Lines: []transactions.Line{
				{Feature: "llm_input_tokens", Quantity: "2000", EventType: "llm_call"},
				{Feature: "llm_output_tokens", Quantity: "4000", EventType: "llm_call", Estimated: true},
			},
			TransactionID: r.Header.Get("X-Request-ID"),
		})
		if err != nil {
			transactions.WriteError(w, err)
			return
		}
		output, err := generate(r.Context())
		if err != nil {
			_ = h.Release() // the call did not run: nothing is charged
			http.Error(w, "the report could not be generated", http.StatusBadGateway)
			return
		}
		_ = h.Settle(
			transactions.SettleLine{Feature: "llm_input_tokens", Quantity: "1830"},
			transactions.SettleLine{Feature: "llm_output_tokens", Quantity: "412"},
		)
		_, _ = w.Write(output)
	}
	_ = handler
}

// Hold a route to one paid call, behind RequireBearer.
func ExampleClient_ConsumeMiddleware() {
	rs, err := resourceserver.New(resourceserver.Config{
		Issuers:  []string{"https://acme.auth.us.pontive.app"},
		Resource: "https://api.acme.com",
	})
	if err != nil {
		log.Fatal(err)
	}
	d, err := transactions.New(transactions.Config{})
	if err != nil {
		log.Fatal(err)
	}

	pay := d.ConsumeMiddleware(func(r *http.Request) (transactions.ConsumeRequest, error) {
		key := r.Header.Get("Idempotency-Key")
		if key == "" {
			// The caller's to fix: 400 invalid_request, saying what to send.
			return transactions.ConsumeRequest{}, &transactions.CallerError{Message: "send the call again with an Idempotency-Key header"}
		}
		return transactions.ConsumeRequest{
			Permission:    "invoice_pay",
			Resource:      transactions.Resource{Type: "invoice", ID: r.PathValue("id")},
			Feature:       "ai_credits",
			Quantity:      "12",
			TransactionID: key,
			Approval:      &transactions.Approval{Summary: "Pay invoice " + r.PathValue("id")},
		}, nil
	})
	mux := http.NewServeMux()
	mux.Handle("POST /invoices/{id}/pay", rs.RequireBearer()(pay(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = transactions.DecisionFrom(r.Context()) // allowed and paid
		w.WriteHeader(http.StatusNoContent)
	}))))
}

func generate(context.Context) ([]byte, error) { return []byte("report"), nil }
