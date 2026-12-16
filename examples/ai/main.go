// Command ai is an API whose LLM calls are metered for its caller with the
// billing/ai transport: each call made with the official OpenAI and
// Anthropic Go SDKs is held for the caller's organization before the
// provider is called, settled from the tokens it used after, and refused
// once the credits are spent. It is the README's AI wiring, and
// main_test.go runs it with both SDKs against fake providers and a fake
// billing.
//
//	PONTIVE_ISSUER=https://acme-x7k2p9qa-dev.auth.us.pontive.dev \
//	API_RESOURCE=http://localhost:8080 \
//	PONTIVE_SECRET_KEY=… OPENAI_API_KEY=… ANTHROPIC_API_KEY=… \
//	go run ./ai
//
// Import the ai_credits_starter catalog template first, in the Pontive
// dashboard or with ../templates: its features are the ones the calls are
// held and settled on.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	anthropicoption "github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/openai/openai-go/v4"
	openaioption "github.com/openai/openai-go/v4/option"

	"github.com/pontivehq/pontive-go/billing"
	"github.com/pontivehq/pontive-go/billing/ai"
	"github.com/pontivehq/pontive-go/resourceserver"
)

func main() {
	rs, err := resourceserver.New(resourceserver.Config{
		Issuers:  []string{os.Getenv("PONTIVE_ISSUER")},
		Resource: os.Getenv("API_RESOURCE"),
	})
	if err != nil {
		log.Fatal(err)
	}
	bc, err := billing.New(billing.Config{}) // PONTIVE_SECRET_KEY: a secret key with the decision role
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = bc.Close(ctx) // sends the settles still pending
	}()

	// One HTTP client for both SDKs: every call through it is metered.
	hc := &http.Client{Transport: ai.Transport(nil, ai.Strict())}
	a := &app{
		billing:   bc,
		openai:    openai.NewClient(openaioption.WithHTTPClient(hc)),       // OPENAI_API_KEY
		anthropic: anthropic.NewClient(anthropicoption.WithHTTPClient(hc)), // ANTHROPIC_API_KEY
	}
	log.Println("listening on :8080")
	srv := &http.Server{Addr: ":8080", Handler: routes(rs, a), ReadHeaderTimeout: 10 * time.Second}
	log.Print(srv.ListenAndServe())
}

type app struct {
	billing   *billing.Client
	openai    openai.Client
	anthropic anthropic.Client
}

func routes(rs *resourceserver.ResourceServer, a *app) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /ask", rs.RequireBearer()(http.HandlerFunc(a.ask)))
	mux.Handle("POST /stream", rs.RequireBearer()(http.HandlerFunc(a.stream)))
	return rs.WellKnown(mux)
}

type question struct {
	Question string `json:"question"`
}

// metered is the request's context, its LLM calls metered for the caller.
func (a *app) metered(r *http.Request) context.Context {
	p := resourceserver.PrincipalFrom(r.Context())
	return ai.Bind(r.Context(), a.billing.Entitlements.FromToken(p), ai.Preset(ai.PresetStarter))
}

// ask answers a question with OpenAI's Chat Completions.
func (a *app) ask(w http.ResponseWriter, r *http.Request) {
	var q question
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
		http.Error(w, "a JSON question", http.StatusBadRequest)
		return
	}
	res, err := a.openai.Chat.Completions.New(a.metered(r), openai.ChatCompletionNewParams{
		Model:               openai.ChatModelGPT5_4Mini,
		Messages:            []openai.ChatCompletionMessageParamUnion{openai.UserMessage(q.Question)},
		MaxCompletionTokens: openai.Int(800),
	})
	if failed(w, err) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"answer": res.Choices[0].Message.Content})
}

// stream streams Claude's answer to a question as it is written.
func (a *app) stream(w http.ResponseWriter, r *http.Request) {
	var q question
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
		http.Error(w, "a JSON question", http.StatusBadRequest)
		return
	}
	stream := a.anthropic.Messages.NewStreaming(a.metered(r), anthropic.MessageNewParams{
		Model:     anthropic.ModelClaudeOpus5_5,
		MaxTokens: 1024,
		Messages:  []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock(q.Question))},
	})
	defer func() { _ = stream.Close() }() // a stream closed early settles what it used
	started := false
	for stream.Next() {
		delta, ok := stream.Current().AsAny().(anthropic.ContentBlockDeltaEvent)
		if !ok {
			continue
		}
		if text, ok := delta.Delta.AsAny().(anthropic.TextDelta); ok {
			if !started {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				started = true
			}
			_, _ = w.Write([]byte(text.Text))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
	}
	if err := stream.Err(); err != nil && !started {
		failed(w, err)
	}
}

// failed answers a call that failed: refused by billing before the
// provider was called, billing unavailable, or the provider's failure.
func failed(w http.ResponseWriter, err error) bool {
	var refused *ai.RefusedError
	switch {
	case err == nil:
		return false
	case errors.As(err, &refused) && refused.ActorLimitReached() != nil:
		// A limit on this member, agent or third-party client.
		http.Error(w, "your limit is reached", http.StatusTooManyRequests)
	case errors.As(err, &refused):
		http.Error(w, "out of AI credits: "+refused.Reason, http.StatusPaymentRequired)
	case errors.Is(err, billing.ErrUnavailable):
		http.Error(w, "billing is unavailable, try again", http.StatusServiceUnavailable)
	default:
		log.Printf("LLM call: %v", err)
		http.Error(w, "the model failed", http.StatusBadGateway)
	}
	return true
}
