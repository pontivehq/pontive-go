package billing_test

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/pontivehq/pontive-go/billing"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// Bill an API call's usage to the caller's organization, attributed to the
// caller: the user, the agent acting for them, or the third-party client
// they came through.
func Example() {
	b, err := billing.New(billing.Config{}) // PONTIVE_SECRET_KEY: a secret key with the decision role
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = b.Close(ctx) // sends what is pending
	}()

	handler := func(w http.ResponseWriter, r *http.Request) {
		p := resourceserver.PrincipalFrom(r.Context())
		requestID := r.Header.Get("X-Request-ID")

		res, err := b.Entitlements.FromToken(p).Consume(r.Context(), billing.ConsumeRequest{
			Feature: "ai_credits", Quantity: "12", TransactionID: requestID,
		})
		var apiErr *management.APIError
		switch {
		case errors.Is(err, billing.ErrCustomerUnresolved):
			http.Error(w, "no billing account for this caller", http.StatusUnprocessableEntity) // customer_unresolved, as the API answers it
			return
		case errors.Is(err, management.ErrConsumeBusy) && errors.As(err, &apiErr):
			// Still busy after the retries: ask the caller to come back.
			if d, ok := apiErr.RetryAfter(); ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(d.Seconds())+1))
			}
			http.Error(w, "busy, try again", http.StatusServiceUnavailable)
			return
		case err != nil:
			http.Error(w, "billing unavailable", http.StatusServiceUnavailable)
			return
		case res.ActorLimitReached() != nil:
			// A limit on this member, agent or third-party client, not the
			// organization's own allowance.
			l := res.ActorLimitReached()
			msg := "the " + l.Source + " limit for " + l.Target.Type + " is reached"
			if l.Used != nil { // null when the limit's meter no longer counts
				msg += ": " + *l.Used + " of " + l.Allowance
			}
			http.Error(w, msg, http.StatusTooManyRequests)
			return
		case !res.Allowed:
			// A denial always names its reason; an allowed answer's is null.
			http.Error(w, "limit reached: "+*res.Reason, http.StatusPaymentRequired)
			return
		}

		// … do the work, then record what it used.
		err = b.Usage.FromToken(p).Track(r.Context(), billing.Event{
			TransactionID: requestID,
			EventType:     "llm_completion",
			Properties:    map[string]any{"model": "gpt-5", "input_tokens": 1830, "output_tokens": 412},
		})
		if err != nil {
			log.Printf("usage not tracked: %v", err)
		}
	}
	_ = handler
}

// An agent's own token outside any organization names the Customer that
// pays; the attribution still comes from the token.
func ExampleUsage_FromToken() {
	b, _ := billing.New(billing.Config{})
	handler := func(w http.ResponseWriter, r *http.Request) {
		p := resourceserver.PrincipalFrom(r.Context())
		_ = b.Usage.FromToken(p, billing.TokenOptions{CustomerID: "cus_…"}).Track(r.Context(), billing.Event{
			TransactionID: r.Header.Get("X-Request-ID"),
			EventType:     "search",
		})
	}
	_ = handler
}
