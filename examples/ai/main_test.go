package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2"
	anthropicoption "github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/openai/openai-go/v4"
	openaioption "github.com/openai/openai-go/v4/option"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/billing"
	"github.com/pontivehq/pontive-go/billing/ai"
	"github.com/pontivehq/pontive-go/internal/testissuer"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

const resource = "http://localhost:8080"

// seen is what a fake received, by path, in order.
type seen struct {
	mu     sync.Mutex
	paths  []string
	bodies map[string][]map[string]any
	header map[string][]http.Header
}

func (s *seen) add(r *http.Request) map[string]any {
	body, _ := io.ReadAll(r.Body)
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bodies == nil {
		s.bodies, s.header = map[string][]map[string]any{}, map[string][]http.Header{}
	}
	s.paths = append(s.paths, r.URL.Path)
	s.bodies[r.URL.Path] = append(s.bodies[r.URL.Path], m)
	s.header[r.URL.Path] = append(s.header[r.URL.Path], r.Header.Clone())
	return m
}

func (s *seen) of(path string) []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bodies[path]
}

func (s *seen) headers(path string) []http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.header[path]
}

// fakeBilling is billing's holds; refuse and nearLimit script its next
// answers.
type fakeBilling struct {
	seen
	refuse, nearLimit bool
}

func (b *fakeBilling) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	body := b.add(r)
	rec.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/v1/entitlements/holds" && b.refuse:
		_, _ = io.WriteString(rec, `{"object":"entitlement_hold","allowed":false,"reason":"balance_exhausted","feature":"llm_input_tokens","on_unavailable":{},"warnings":[]}`)
	case r.URL.Path == "/v1/entitlements/holds":
		lines, _ := json.Marshal(body["lines"])
		near := b.nearLimit
		b.nearLimit = false
		_, _ = fmt.Fprintf(rec, `{"object":"entitlement_hold","allowed":true,"near_limit":%v,"on_unavailable":{},"warnings":[],
			"hold":{"hold_id":"hold_%s","status":"held","lines":%s}}`, near, body["transaction_id"], lines)
	default: // a settle or a release
		_, _ = io.WriteString(rec, `{"object":"hold_settlement","event_ids":[]}`)
	}
	return rec.Result(), nil
}

// settled are the settles' lines' quantities, by feature.
func (b *fakeBilling) settled(t *testing.T) []map[string]string {
	t.Helper()
	var out []map[string]string
	b.mu.Lock()
	defer b.mu.Unlock()
	for path, bodies := range b.bodies {
		if !strings.HasSuffix(path, "/settle") {
			continue
		}
		for _, body := range bodies {
			q := map[string]string{}
			for _, l := range body["lines"].([]any) {
				m := l.(map[string]any)
				q[m["feature"].(string)] = m["quantity"].(string)
			}
			out = append(out, q)
		}
	}
	return out
}

// provider is OpenAI and Anthropic.
type provider struct {
	seen
	failFirst bool
}

func (p *provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body := p.add(r)
	switch r.URL.Path {
	case "/v1/chat/completions":
		if p.failFirst {
			p.failFirst = false
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":{"message":"overloaded","type":"server_error"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "req_oai")
		_, _ = fmt.Fprintf(w, `{"id":"chatcmpl_1","object":"chat.completion","created":1,"model":"%s-2026",
			"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"42"}}],
			"usage":{"prompt_tokens":25,"completion_tokens":7,"total_tokens":32,"prompt_tokens_details":{"cached_tokens":5}}}`, body["model"])
	case "/v1/messages/count_tokens":
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"input_tokens":9}`)
	case "/v1/messages":
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Request-Id", "req_ant")
		for _, e := range []string{
			`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5","content":[],"usage":{"input_tokens":9,"cache_read_input_tokens":4,"output_tokens":1}}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Forty"}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"-two"}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}`,
			`{"type":"message_stop"}`,
		} {
			var typ struct{ Type string }
			_ = json.Unmarshal([]byte(e), &typ)
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", typ.Type, e)
		}
	default:
		http.NotFound(w, r)
	}
}

type harness struct {
	h        http.Handler
	billing  *fakeBilling
	bc       *billing.Client
	provider *provider
	token    string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	is := testissuer.New(t)
	rs, err := resourceserver.New(resourceserver.Config{Issuers: []string{is.URL}, Resource: resource})
	if err != nil {
		t.Fatal(err)
	}
	fb := &fakeBilling{}
	mc, err := management.New(management.Config{
		Credential:    pontive.SecretKey("pontive_sk_us_test"),
		ManagementURL: "https://api.us.pontive.com",
		HTTPClient:    &http.Client{Transport: fb},
	})
	if err != nil {
		t.Fatal(err)
	}
	bc, err := billing.New(billing.Config{Management: mc})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bc.Close(context.Background()) })

	p := &provider{}
	srv := httptest.NewTLSServer(p)
	t.Cleanup(srv.Close)
	hc := &http.Client{Transport: ai.Transport(srv.Client().Transport, ai.Strict())}
	a := &app{
		billing: bc,
		openai: openai.NewClient(openaioption.WithBaseURL(srv.URL+"/v1/"), openaioption.WithAPIKey("sk-test"),
			openaioption.WithHTTPClient(hc), openaioption.WithMaxRetries(1)),
		anthropic: anthropic.NewClient(anthropicoption.WithBaseURL(srv.URL), anthropicoption.WithAPIKey("sk-ant-test"),
			anthropicoption.WithHTTPClient(hc), anthropicoption.WithMaxRetries(1)),
	}
	token := is.AccessToken(resource, testissuer.Claims{"org_id": "org_acme"})
	return &harness{h: routes(rs, a), billing: fb, bc: bc, provider: p, token: token}
}

func (h *harness) post(t *testing.T, path, question string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"question":"`+question+`"}`))
	r.Header.Set("Authorization", "Bearer "+h.token)
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, r)
	if err := h.bc.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	return rec
}

// TestOpenAIWithItsSDKsRetry runs a Chat Completions call through the
// official SDK: its first attempt fails and is released, and the SDK's
// retry is held again under the same transaction id and settled.
func TestOpenAIWithItsSDKsRetry(t *testing.T) {
	h := newHarness(t)
	h.provider.failFirst = true
	rec := h.post(t, "/ask", "What is six times seven?")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"answer":"42"`) {
		t.Fatalf("ask: %d %s", rec.Code, rec.Body.String())
	}
	holds := h.billing.of("/v1/entitlements/holds")
	if len(holds) != 2 || holds[0]["transaction_id"] != holds[1]["transaction_id"] {
		t.Fatalf("holds: %v", holds)
	}
	txid := holds[0]["transaction_id"].(string)
	if n := len(h.billing.of("/v1/entitlements/holds/hold_" + txid + "/release")); n != 1 {
		t.Fatalf("%d releases of the failed attempt", n)
	}
	settled := h.billing.settled(t)
	want := map[string]string{"llm_input_tokens": "20", "llm_cached_input_tokens": "5", "llm_output_tokens": "7"}
	if len(settled) != 1 || fmt.Sprint(settled[0]) != fmt.Sprint(want) {
		t.Fatalf("settled: %v", settled)
	}
	if hdr := h.provider.headers("/v1/chat/completions"); hdr[1].Get("X-Stainless-Retry-Count") != "1" {
		t.Fatalf("the SDK's retry header: %v", hdr[1])
	}
}

// TestAnthropicStreamNearTheLimit streams a Messages call through the
// official SDK near the limit: the input is counted with the call's own
// credentials, held again, and the stream settled by token type.
func TestAnthropicStreamNearTheLimit(t *testing.T) {
	h := newHarness(t)
	h.billing.nearLimit = true
	rec := h.post(t, "/stream", "What is six times seven?")
	if rec.Code != http.StatusOK || rec.Body.String() != "Forty-two" {
		t.Fatalf("stream: %d %q", rec.Code, rec.Body.String())
	}
	counts := h.provider.headers("/v1/messages/count_tokens")
	if len(counts) != 1 || counts[0].Get("Authorization") != "Bearer sk-ant-test" || counts[0].Get("Anthropic-Version") == "" {
		t.Fatalf("counts: %v", counts)
	}
	holds := h.billing.of("/v1/entitlements/holds")
	if len(holds) != 2 || !bytes.Contains(must(json.Marshal(holds[1]["lines"])), []byte(`"quantity":"9"`)) {
		t.Fatalf("holds: %v", holds)
	}
	settled := h.billing.settled(t)
	want := map[string]string{"llm_input_tokens": "9", "llm_cached_input_tokens": "4", "llm_output_tokens": "3"}
	if len(settled) != 1 || fmt.Sprint(settled[0]) != fmt.Sprint(want) {
		t.Fatalf("settled: %v", settled)
	}
}

// TestARefusedCallNeverReachesTheProvider: out of credits, the SDK's call
// answers *ai.RefusedError, retried by the SDK from memory.
func TestARefusedCallNeverReachesTheProvider(t *testing.T) {
	h := newHarness(t)
	h.billing.refuse = true
	rec := h.post(t, "/ask", "What is six times seven?")
	if rec.Code != http.StatusPaymentRequired || !strings.Contains(rec.Body.String(), "balance_exhausted") {
		t.Fatalf("ask: %d %s", rec.Code, rec.Body.String())
	}
	if n := len(h.billing.of("/v1/entitlements/holds")); n != 1 || len(h.provider.paths) != 0 {
		t.Fatalf("%d holds, provider called %v", n, h.provider.paths)
	}
	rec = h.post(t, "/stream", "What is six times seven?")
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("stream: %d %s", rec.Code, rec.Body.String())
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
