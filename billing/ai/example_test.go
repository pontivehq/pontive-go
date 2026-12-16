package ai_test

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/pontivehq/pontive-go/billing"
	"github.com/pontivehq/pontive-go/billing/ai"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// Meter a handler's LLM calls for its caller. With the OpenAI or Anthropic
// Go SDK, give the client the HTTP client, option.WithHTTPClient(hc), and
// pass the bound context to the call; here a plain request stands in.
func Example() {
	b, err := billing.New(billing.Config{}) // PONTIVE_SECRET_KEY: a secret key with the decision role
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = b.Close(ctx) // sends the settles still pending
	}()
	hc := &http.Client{Transport: ai.Transport(nil, ai.Strict())}

	handler := func(w http.ResponseWriter, r *http.Request) {
		p := resourceserver.PrincipalFrom(r.Context())
		ctx := ai.Bind(r.Context(), b.Entitlements.FromToken(p), ai.Preset(ai.PresetStarter),
			ai.Properties(map[string]any{"feature_area": "summaries"}))

		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.openai.com/v1/chat/completions",
			strings.NewReader(`{"model":"gpt-5.4-mini","max_completion_tokens":800,"messages":[{"role":"user","content":"Summarize…"}]}`))
		req.Header.Set("Authorization", "Bearer "+"sk-…")
		res, err := hc.Do(req)
		var refused *ai.RefusedError
		switch {
		case errors.As(err, &refused) && refused.ActorLimitReached() != nil:
			http.Error(w, "your limit is reached", http.StatusTooManyRequests)
			return
		case errors.As(err, &refused):
			http.Error(w, "out of AI credits: "+refused.Reason, http.StatusPaymentRequired)
			return
		case errors.Is(err, billing.ErrUnavailable):
			http.Error(w, "billing is unavailable", http.StatusServiceUnavailable)
			return
		case err != nil:
			http.Error(w, "the model failed", http.StatusBadGateway)
			return
		}
		defer func() { _ = res.Body.Close() }() // the call is settled once its body is read or closed
		// … read the answer.
	}
	_ = handler
}

// Hold and settle a request's calls under its own transaction id, the same
// on every retry of the request, such as its Idempotency-Key: the first call
// takes it, the next ones {id}.2, {id}.3.
func ExampleTransactionID() {
	b, _ := billing.New(billing.Config{})
	handler := func(w http.ResponseWriter, r *http.Request) {
		p := resourceserver.PrincipalFrom(r.Context())
		ctx := ai.Bind(r.Context(), b.Entitlements.FromToken(p), ai.TransactionID(r.Header.Get("Idempotency-Key")))
		_ = ctx // client.Responses.New(ctx, params)
	}
	_ = handler
}
