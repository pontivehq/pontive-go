package ai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pontivehq/pontive-go/billing"
	"github.com/pontivehq/pontive-go/management"
)

const (
	chatURL       = "https://api.openai.test/v1/chat/completions"
	responsesURL  = "https://api.openai.test/v1/responses"
	embeddingsURL = "https://api.openai.test/v1/embeddings"
	messagesURL   = "https://api.anthropic.test/v1/messages"
)

// chatBody is 30 bytes of text: an estimate of 10 tokens.
const chatBody = `{"model":"gpt-x","max_completion_tokens":800,"messages":[{"role":"user","content":"abcdefghijabcdefghijabcdefghij"}]}`

// messagesBody is an Anthropic call of 30 bytes of text: an estimate of 10
// tokens.
const messagesBody = `{"model":"claude-x","max_tokens":64,"messages":[{"role":"user","content":"abcdefghijabcdefghijabcdefghij"}]}`

func TestAChatCompletionIsHeldThenSettledFromItsUsage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeChat, answerJSON(`{"id":"chatcmpl_1","object":"chat.completion","model":"gpt-x-2026-01-01",
			"choices":[{"index":0,"message":{"role":"assistant","content":"{\"usage\":{\"prompt_tokens\":1}}"}}],
			"usage":{"prompt_tokens":1000,"completion_tokens":50,"total_tokens":1050,"prompt_tokens_details":{"cached_tokens":200}}}`))
		res, err := e.post(e.bind(t.Context(), Properties(map[string]any{"feature_area": "chat", "model": "spoofed"})), t, chatURL, chatBody, 0)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK || !strings.Contains(read(t, res), "chatcmpl_1") {
			t.Fatal("the answer was not passed through")
		}
		e.flush(t)

		holds := e.billing.holds(t)
		if len(holds) != 1 {
			t.Fatalf("%d holds", len(holds))
		}
		hold := holds[0]
		held := lines(t, hold)
		in := held["llm_input_tokens"]
		wantProps := map[string]any{"provider": "openai", "model": "gpt-x", "feature_area": "chat", "call": true}
		switch {
		case !strings.HasPrefix(hold["transaction_id"].(string), "llm_"), hold["estimate_margin"] != "0.5":
			t.Fatalf("hold: %v", hold)
		case !reflect.DeepEqual(quantities(t, hold), map[string]string{"llm_input_tokens": "10", "llm_output_tokens": "800", "llm_cached_input_tokens": "1", "llm_cache_write_tokens": "1"}):
			t.Fatalf("held: %v", quantities(t, hold))
		case in["estimated"] != true, held["llm_output_tokens"]["estimated"] != nil, in["event_type"] != "llm_call":
			t.Fatalf("input line: %v", in)
		case held["llm_cached_input_tokens"]["estimated"] != true, held["llm_cache_write_tokens"]["estimated"] != true:
			t.Fatalf("cache lines: %v", held)
		case !reflect.DeepEqual(featureOrder(t, hold), []string{"llm_input_tokens", "llm_cached_input_tokens", "llm_cache_write_tokens", "llm_output_tokens"}):
			t.Fatalf("the hold's order: %v", featureOrder(t, hold))
		case !reflect.DeepEqual(in["properties"], wantProps):
			t.Fatalf("properties: %v", in["properties"])
		}
		if callLines(t, hold) != 1 {
			t.Fatalf("the call is on %d hold lines", callLines(t, hold))
		}

		settles := e.billing.settles(t)
		if len(settles) != 1 {
			t.Fatalf("%d settles", len(settles))
		}
		if got := quantities(t, settles[0]); !reflect.DeepEqual(got, map[string]string{"llm_input_tokens": "800", "llm_cached_input_tokens": "200", "llm_output_tokens": "50"}) {
			t.Fatalf("settled: %v", got)
		}
		if got := featureOrder(t, settles[0]); !reflect.DeepEqual(got, []string{"llm_input_tokens", "llm_cached_input_tokens", "llm_output_tokens"}) {
			t.Fatalf("the settle's order: %v", got)
		}
		props := lines(t, settles[0])["llm_output_tokens"]["properties"]
		if !reflect.DeepEqual(props, map[string]any{"model": "gpt-x-2026-01-01", "request_id": "req_123"}) {
			t.Fatalf("settle properties: %v", props)
		}
		if first := lines(t, settles[0])["llm_input_tokens"]["properties"].(map[string]any); first["call"] != true || callLines(t, settles[0]) != 1 {
			t.Fatalf("the call is not on the settle's first line alone: %v", lines(t, settles[0]))
		}
		if routes := e.billing.with(routeHoldPrefix, "/settle"); routes[0].route != routeHoldPrefix+"hold_1/settle" {
			t.Fatalf("settled %s", routes[0].route)
		}
		if errs := e.errs.all(); len(errs) != 0 {
			t.Fatalf("reported: %v", errs)
		}
	})
}

func TestAStreamedChatCompletionAsksForItsUsageAndSettlesFromIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeChat, answerStream(
			`data: {"id":"c1","model":"gpt-x","choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}`,
			`data: {"id":"c1","model":"gpt-x","choices":[{"index":0,"delta":{"content":"Hel"}}]}`,
			`data: {"id":"c1","model":"gpt-x","choices":[{"index":0,"delta":{"content":"lo"}}]}`,
			`data: {"id":"c1","model":"gpt-x","choices":[],"usage":{"prompt_tokens":12,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":0}}}`,
			`data: [DONE]`,
		))
		body := `{"model":"gpt-x","stream":true,"messages":[{"role":"user","content":"hello"}]}`
		res, err := e.post(e.bind(t.Context()), t, chatURL, body, 0)
		if err != nil {
			t.Fatal(err)
		}
		out := read(t, res)
		if !strings.Contains(out, "[DONE]") {
			t.Fatalf("stream: %s", out)
		}
		e.flush(t)
		sent := e.provider.of(routeChat)[0].json(t)
		if so, _ := sent["stream_options"].(map[string]any); so["include_usage"] != true {
			t.Fatalf("include_usage was not set: %s", e.provider.of(routeChat)[0].body)
		}
		if held := quantities(t, e.billing.holds(t)[0]); held["llm_output_tokens"] != "4096" {
			t.Fatalf("a request without a maximum holds %v", held)
		}
		if got := quantities(t, e.billing.settles(t)[0]); !reflect.DeepEqual(got, map[string]string{"llm_input_tokens": "12", "llm_output_tokens": "2"}) {
			t.Fatalf("settled: %v", got)
		}
		props := lines(t, e.billing.settles(t)[0])["llm_input_tokens"]["properties"].(map[string]any)
		if props["request_id"] != "req_456" || props["estimated"] != nil {
			t.Fatalf("properties: %v", props)
		}
	})
}

func TestAStreamClosedBeforeItsUsageSettlesTheEstimateAndItsDeltas(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeChat, answerStream(
			`data: {"id":"c1","model":"gpt-x","choices":[{"index":0,"delta":{"role":"assistant"}}]}`,
			`data: {"id":"c1","model":"gpt-x","choices":[{"index":0,"delta":{"content":"a"}}]}`,
			`data: {"id":"c1","model":"gpt-x","choices":[{"index":0,"delta":{"content":"b"}}]}`,
			`data: {"id":"c1","model":"gpt-x","choices":[{"index":0,"delta":{"content":"c"}}]}`,
		))
		body := `{"model":"gpt-x","stream":true,"stream_options":{"include_obfuscation":false},"max_tokens":100,"messages":[{"role":"user","content":"abcdefghijabcdefghijabcdefghij"}]}`
		res, err := e.post(e.bind(t.Context()), t, chatURL, body, 0)
		if err != nil {
			t.Fatal(err)
		}
		// The user stops the stream after the third delta.
		buf := make([]byte, 4096)
		_, _ = io.ReadAtLeast(res.Body, buf, 1)
		_ = res.Body.Close()
		e.flush(t)
		sent := e.provider.of(routeChat)[0].json(t)
		so := sent["stream_options"].(map[string]any)
		if so["include_usage"] != true || so["include_obfuscation"] != false {
			t.Fatalf("stream_options: %v", so)
		}
		settle := e.billing.settles(t)[0]
		if got := quantities(t, settle); !reflect.DeepEqual(got, map[string]string{"llm_input_tokens": "10", "llm_output_tokens": "3"}) {
			t.Fatalf("settled: %v", got)
		}
		for f, l := range lines(t, settle) {
			if l["properties"].(map[string]any)["estimated"] != true {
				t.Fatalf("%s is not marked estimated", f)
			}
		}
	})
}

func TestAnAnthropicStreamSettlesEachTokenType(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeMessages, answerStream(
			"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-x\",\"usage\":{\"input_tokens\":10,\"cache_read_input_tokens\":5,\"cache_creation_input_tokens\":3,\"output_tokens\":1}}}",
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}",
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi\"}}",
			"event: ping\ndata: {\"type\":\"ping\"}",
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":42}}",
			"event: message_stop\ndata: {\"type\":\"message_stop\"}",
		))
		body := `{"model":"claude-x","max_tokens":1024,"stream":true,"system":"be brief","messages":[{"role":"user","content":[{"type":"text","text":"hello"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]}]}`
		res, err := e.post(e.bind(t.Context()), t, messagesURL, body, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		hold := e.billing.holds(t)[0]
		// "be brief" and "hello": 13 bytes, 5 tokens, and an image.
		if held := quantities(t, hold); held["llm_input_tokens"] != "1605" || held["llm_output_tokens"] != "1024" {
			t.Fatalf("held: %v", held)
		}
		if p := lines(t, hold)["llm_input_tokens"]["properties"].(map[string]any); p["provider"] != "anthropic" || p["model"] != "claude-x" {
			t.Fatalf("properties: %v", p)
		}
		want := map[string]string{"llm_input_tokens": "10", "llm_cached_input_tokens": "5", "llm_cache_write_tokens": "3", "llm_output_tokens": "42"}
		if got := quantities(t, e.billing.settles(t)[0]); !reflect.DeepEqual(got, want) {
			t.Fatalf("settled: %v", got)
		}
		if p := lines(t, e.billing.settles(t)[0])["llm_output_tokens"]["properties"].(map[string]any); p["request_id"] != "req_456" || p["model"] != "claude-x" {
			t.Fatalf("properties: %v", p)
		}
	})
}

func TestAnAnthropicStreamStoppedEarlyCountsItsDeltas(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeMessages, answerStream(
			"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-x\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}",
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"a\"}}",
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"b\"}}",
		))
		res, err := e.post(e.bind(t.Context()), t, messagesURL, `{"model":"claude-x","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}`, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		settle := e.billing.settles(t)[0]
		if got := quantities(t, settle); !reflect.DeepEqual(got, map[string]string{"llm_input_tokens": "10", "llm_output_tokens": "2"}) {
			t.Fatalf("settled: %v", got)
		}
		l := lines(t, settle)
		if l["llm_output_tokens"]["properties"].(map[string]any)["estimated"] != true || l["llm_input_tokens"]["properties"].(map[string]any)["estimated"] != nil {
			t.Fatalf("estimated: %v", l)
		}
	})
}

func TestAResponsesCallSettlesItsCachedInputApart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeResponses, answerJSON(`{"id":"resp_1","object":"response","model":"gpt-x","output":[],
			"usage":{"input_tokens":100,"input_tokens_details":{"cached_tokens":30,"cache_write_tokens":20},"output_tokens":20,"output_tokens_details":{"reasoning_tokens":5}}}`))
		res, err := e.post(e.bind(t.Context()), t, responsesURL, `{"model":"gpt-x","input":"hi","max_output_tokens":300}`, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		if held := quantities(t, e.billing.holds(t)[0]); held["llm_output_tokens"] != "300" || held["llm_input_tokens"] != "1" {
			t.Fatalf("held: %v", held)
		}
		want := map[string]string{"llm_input_tokens": "50", "llm_cached_input_tokens": "30", "llm_cache_write_tokens": "20", "llm_output_tokens": "20"}
		if got := quantities(t, e.billing.settles(t)[0]); !reflect.DeepEqual(got, want) {
			t.Fatalf("settled: %v", got)
		}
		if p := lines(t, e.billing.settles(t)[0])["llm_input_tokens"]["properties"].(map[string]any); p["request_id"] != "req_123" {
			t.Fatalf("properties: %v", p)
		}
	})
}

func TestAStreamedResponsesCallSettlesFromItsLastEvent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeResponses, answerStream(
			"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-x\",\"usage\":null}}",
			"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"a\"}",
			"event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-x\",\"usage\":{\"input_tokens\":7,\"output_tokens\":300}}}",
		))
		res, err := e.post(e.bind(t.Context()), t, responsesURL, `{"model":"gpt-x","stream":true,"input":[{"role":"user","content":[{"type":"input_text","text":"hi"}]}]}`, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		if got := quantities(t, e.billing.settles(t)[0]); !reflect.DeepEqual(got, map[string]string{"llm_input_tokens": "7", "llm_output_tokens": "300"}) {
			t.Fatalf("settled: %v", got)
		}
		if len(e.provider.of(routeChat)) != 0 || e.provider.of(routeResponses)[0].json(t)["stream_options"] != nil {
			t.Fatal("a Responses call was changed")
		}
	})
}

func TestAnEmbeddingsCallHoldsAndSettlesItsInputOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeEmbeddings, answerJSON(`{"object":"list","model":"emb-x","data":[],"usage":{"prompt_tokens":6,"total_tokens":6}}`))
		res, err := e.post(e.bind(t.Context()), t, embeddingsURL, `{"model":"emb-x","input":[[1,2,3],[4,5,6]]}`, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		hold := e.billing.holds(t)[0]
		want := map[string]string{"llm_input_tokens": "6", "llm_cached_input_tokens": "1", "llm_cache_write_tokens": "1"}
		if held := quantities(t, hold); !reflect.DeepEqual(held, want) || lines(t, hold)["llm_input_tokens"]["estimated"] != nil {
			t.Fatalf("token ids are exact, and no output is held: %v", lines(t, hold))
		}
		if got := quantities(t, e.billing.settles(t)[0]); !reflect.DeepEqual(got, map[string]string{"llm_input_tokens": "6"}) {
			t.Fatalf("settled: %v", got)
		}
	})
}

func TestAnAnswerWithoutUsageSettlesWhatWasHeld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeChat, answerJSON(`{"id":"chatcmpl_1","choices":[]}`), answerJSON(`{"id":"chatcmpl_2","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":4}}`))
		ctx := e.bind(t.Context())
		res, err := e.post(ctx, t, chatURL, chatBody, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		// A body closed unread: the provider charged the call all the same.
		res, err = e.post(ctx, t, chatURL, chatBody, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		e.flush(t)
		held := map[string]string{"llm_input_tokens": "10", "llm_output_tokens": "800"}
		settles := e.billing.settles(t)
		if len(settles) != 2 || !reflect.DeepEqual(quantities(t, settles[0]), held) || !reflect.DeepEqual(quantities(t, settles[1]), held) {
			t.Fatalf("settled: %v", settles)
		}
		for f, l := range lines(t, settles[0]) {
			if l["properties"].(map[string]any)["estimated"] != true {
				t.Fatalf("%s is not marked estimated", f)
			}
		}
	})
}

func TestARefusalForAnAmountIsCountedAndHeldAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.billing.then(routeHold, refusal(management.ReasonBalanceExhausted, "llm_input_tokens"))
		e.provider.then(routeMessages, answerJSON(`{"id":"msg_1","model":"claude-x","usage":{"input_tokens":6,"output_tokens":1}}`))
		e.provider.then(routeTokenCount, answerCount(6))
		body := `{"model":"claude-x","max_tokens":64,"thinking":{"type":"adaptive"},"stream":false,"metadata":{"user_id":"u"},"messages":[{"role":"user","content":"abcdefghijabcdefghijabcdefghij"}]}`
		res, err := e.post(e.bind(t.Context()), t, messagesURL, body, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		holds := e.billing.holds(t)
		if len(holds) != 2 || holds[0]["transaction_id"] != holds[1]["transaction_id"] {
			t.Fatalf("holds: %v", holds)
		}
		again := lines(t, holds[1])["llm_input_tokens"]
		if again["quantity"] != "6" || again["estimated"] != nil {
			t.Fatalf("the count's hold: %v", again)
		}
		counts := e.provider.of(routeTokenCount)
		if len(counts) != 1 {
			t.Fatalf("%d counts", len(counts))
		}
		count := counts[0]
		sent := count.json(t)
		if sent["metadata"] != nil || sent["max_tokens"] != nil || sent["stream"] != nil || sent["thinking"] == nil || sent["model"] != "claude-x" {
			t.Fatalf("count body: %v", sent)
		}
		if count.header.Get("Authorization") != "Bearer sk-provider" || count.header.Get("Idempotency-Key") != "" || count.header.Get(retryHeader) != "" {
			t.Fatalf("count headers: %v", count.header)
		}
	})
}

func TestARefusalTheCountCannotHelpIsTheCallers(t *testing.T) {
	cases := map[string]struct {
		opts   []Option
		body   string
		reply  http.HandlerFunc
		counts int
	}{
		"count never": {
			opts: []Option{CountTokens(CountNever)},
			body: messagesBody,
		},
		"a server tool": {
			body: `{"model":"claude-x","max_tokens":64,"tools":[{"type":"web_search_20260318","name":"web_search"}],"messages":[{"role":"user","content":"abcdefghij"}]}`,
		},
		"a file source": {
			body: `{"model":"claude-x","max_tokens":64,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"file_1"}}]}]}`,
		},
		"a count at the estimate": {
			body:   messagesBody,
			reply:  answerCount(10),
			counts: 1,
		},
		"a count that fails": {
			body:   messagesBody,
			reply:  apiError(http.StatusTooManyRequests, "rate_limit_error"),
			counts: 1,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newEnv(t)
				e.billing.then(routeHold, refusal(management.ReasonAllowanceExhausted, "llm_input_tokens"))
				if c.reply != nil {
					e.provider.then(routeTokenCount, c.reply)
				}
				_, err := e.post(e.bind(t.Context(), c.opts...), t, messagesURL, c.body, 0)
				var refused *RefusedError
				if !errors.As(err, &refused) || refused.Reason != management.ReasonAllowanceExhausted || refused.Feature != "llm_input_tokens" || refused.MeteredLimit() == nil {
					t.Fatalf("err: %v", err)
				}
				if n := len(e.provider.of(routeTokenCount)); n != c.counts {
					t.Fatalf("%d counts, want %d", n, c.counts)
				}
				if len(e.provider.of(routeMessages)) != 0 || len(e.billing.holds(t)) != 1 {
					t.Fatal("the provider was called, or the refusal held again")
				}
			})
		})
	}
}

func TestACountWhoseHoldBillingDoesNotAnswerIsRefusedAndReleased(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.billing.then(routeHold, refusal(management.ReasonBalanceExhausted, "llm_input_tokens"))
		for range billing.DefaultMaxRetries + 1 {
			e.billing.then(routeHold, apiError(http.StatusServiceUnavailable, "unavailable"))
		}
		e.provider.then(routeTokenCount, answerCount(6))
		_, err := e.post(e.bind(t.Context(), TransactionID("req_7")), t, messagesURL, messagesBody, 0)
		var refused *RefusedError
		if !errors.As(err, &refused) || refused.Reason != management.ReasonBalanceExhausted {
			t.Fatalf("err: %v", err)
		}
		e.flush(t)
		rel := e.billing.of(routeReleaseByTransaction)
		if len(rel) != 1 || rel[0].json(t)["transaction_id"] != "req_7" || len(e.provider.of(routeMessages)) != 0 {
			t.Fatalf("a re-hold that may have landed was not released: %d", len(rel))
		}
	})
}

func TestTheRetryMemoryKeepsTheNewest(t *testing.T) {
	var c calls
	now := time.Now()
	for i := range maxRemembered + 10 {
		c.failed([sha256.Size]byte{byte(i), byte(i >> 8)}, "llm_"+strconv.Itoa(i), nil)
		c.failures[[sha256.Size]byte{byte(i), byte(i >> 8)}].at = now.Add(time.Duration(i) * time.Millisecond)
	}
	c.failed([sha256.Size]byte{0xff, 0xff}, "stale", nil)
	c.failures[[sha256.Size]byte{0xff, 0xff}].at = now.Add(-2 * retryWindow)
	c.prune(now.Add(time.Second))
	if len(c.failures) != maxRemembered {
		t.Fatalf("%d remembered", len(c.failures))
	}
	for i := range 10 {
		if _, kept := c.failures[[sha256.Size]byte{byte(i), byte(i >> 8)}]; kept {
			t.Fatalf("attempt %d, among the oldest, was kept", i)
		}
	}
}

func TestANearLimitHoldIsCountedAndReplacedInPlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.billing.then(routeHold, e.billing.nearLimit())
		e.provider.then(routeInputCount, answerJSON(`{"object":"response.input_tokens","input_tokens":4}`))
		e.provider.then(routeResponses, answerJSON(`{"id":"resp_1","model":"gpt-x","usage":{"input_tokens":4,"output_tokens":9}}`))
		body := `{"model":"gpt-x","input":"abcdefghijabcdefghijabcdefghij","store":false,"max_output_tokens":50,"reasoning":{"effort":"low"}}`
		res, err := e.post(e.bind(t.Context()), t, responsesURL, body, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		holds := e.billing.holds(t)
		if len(holds) != 2 || holds[0]["transaction_id"] != holds[1]["transaction_id"] || quantities(t, holds[1])["llm_input_tokens"] != "4" {
			t.Fatalf("holds: %v", holds)
		}
		sent := e.provider.of(routeInputCount)[0].json(t)
		if sent["store"] != nil || sent["max_output_tokens"] != nil || sent["reasoning"] == nil || sent["input"] == nil {
			t.Fatalf("count body: %v", sent)
		}
		if len(e.billing.releases()) != 0 || len(e.billing.settles(t)) != 1 {
			t.Fatal("the replaced hold was released, or not settled")
		}
	})
}

func TestANearLimitHoldRefusedOnItsCountIsReleased(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.billing.then(routeHold, e.billing.nearLimit(), refusal(management.ReasonActorLimitReached, "llm_input_tokens"))
		e.provider.then(routeTokenCount, answerCount(40))
		_, err := e.post(e.bind(t.Context()), t, messagesURL, messagesBody, 0)
		var refused *RefusedError
		if !errors.As(err, &refused) || refused.Reason != management.ReasonActorLimitReached {
			t.Fatalf("err: %v", err)
		}
		e.flush(t)
		if r := e.billing.releases(); !reflect.DeepEqual(r, []string{routeHoldPrefix + "hold_1/release"}) || len(e.provider.of(routeMessages)) != 0 {
			t.Fatalf("releases %v", r)
		}
	})
}

func TestCountAlwaysCountsBeforeTheHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeTokenCount, answerCount(3))
		e.provider.then(routeMessages, answerJSON(`{"id":"msg_1","model":"claude-x","usage":{"input_tokens":3,"output_tokens":1}}`))
		res, err := e.post(e.bind(t.Context(), CountTokens(CountAlways)), t, messagesURL, messagesBody, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		holds := e.billing.holds(t)
		if len(holds) != 1 || quantities(t, holds[0])["llm_input_tokens"] != "3" || lines(t, holds[0])["llm_input_tokens"]["estimated"] != nil {
			t.Fatalf("holds: %v", holds)
		}
	})
}

func TestACountEndpointThatAnswers404IsNotAskedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.billing.then(routeHold, e.billing.nearLimit(), e.billing.nearLimit())
		e.provider.then(routeResponses, answerJSON(`{"usage":{"input_tokens":1,"output_tokens":1}}`), answerJSON(`{"usage":{"input_tokens":1,"output_tokens":1}}`))
		ctx := e.bind(t.Context())
		for range 2 {
			res, err := e.post(ctx, t, responsesURL, `{"model":"gpt-x","input":"hi"}`, 0)
			if err != nil {
				t.Fatal(err)
			}
			_ = read(t, res)
		}
		if n := len(e.provider.of(routeInputCount)); n != 1 {
			t.Fatalf("%d counts", n)
		}
	})
}

func TestAFailedAttemptIsReleasedAndItsRetryHeldUnderTheSameTransaction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeChat, apiError(http.StatusInternalServerError, "server_error"), answerJSON(`{"usage":{"prompt_tokens":5,"completion_tokens":5}}`))
		ctx := e.bind(t.Context())
		res, err := e.post(ctx, t, chatURL, chatBody, 0)
		if err != nil || res.StatusCode != http.StatusInternalServerError {
			t.Fatalf("attempt 1: %v", err)
		}
		_ = read(t, res)
		time.Sleep(500 * time.Millisecond) // the SDK's backoff, while the release lands
		res, err = e.post(ctx, t, chatURL, chatBody, 1)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		holds := e.billing.holds(t)
		if len(holds) != 2 || holds[0]["transaction_id"] != holds[1]["transaction_id"] {
			t.Fatalf("holds: %v", holds)
		}
		releases := e.billing.with(routeHoldPrefix, "/release")
		settles := e.billing.with(routeHoldPrefix, "/settle")
		if len(releases) != 1 || len(settles) != 1 {
			t.Fatalf("%d releases, %d settles", len(releases), len(settles))
		}
		// The retry held only after the release landed.
		if order := e.billing.routes(); !reflect.DeepEqual(order, []string{routeHold, releases[0].route, routeHold, settles[0].route}) {
			t.Fatalf("order: %v", order)
		}
	})
}

// failing is a provider the network does not reach.
type failing struct{}

func (failing) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, errors.New("dial tcp: connection refused")
}

func TestAnAttemptTheNetworkFailsIsReleased(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		rt := Transport(failing{}, Logger(quiet()))
		req, _ := http.NewRequestWithContext(e.bind(t.Context()), http.MethodPost, chatURL, strings.NewReader(chatBody))
		if _, err := rt.RoundTrip(req); err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("err: %v", err)
		}
		e.flush(t)
		if r := e.billing.releases(); len(r) != 1 || len(e.billing.settles(t)) != 0 {
			t.Fatalf("releases: %v", r)
		}
	})
}

func TestARetryBeforeTheReleaseLandsHoldsUnderARetryID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		slow := func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(5 * time.Second)
			writeJSON(w, http.StatusOK, map[string]any{"status": "released"})
		}
		e.billing.then(routeHoldPrefix+"hold_1/release", slow)
		e.provider.then(routeChat, apiError(http.StatusTooManyRequests, "rate_limited"), apiError(http.StatusTooManyRequests, "rate_limited"),
			answerJSON(`{"usage":{"prompt_tokens":5,"completion_tokens":5}}`))
		ctx := e.bind(t.Context(), TransactionID("req_42"))
		for retry := range 3 {
			res, err := e.post(ctx, t, chatURL, chatBody, retry)
			if err != nil {
				t.Fatal(err)
			}
			_ = read(t, res)
			time.Sleep(time.Second)
		}
		e.flush(t)
		var ids []any
		for _, h := range e.billing.holds(t) {
			ids = append(ids, h["transaction_id"])
		}
		// The second attempt's release landed before the third.
		if !reflect.DeepEqual(ids, []any{"req_42", "req_42-r1", "req_42-r1"}) {
			t.Fatalf("transaction ids: %v", ids)
		}
	})
}

func TestAFixedTransactionIDNumbersTheBindingsLaterCalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		for range 3 {
			e.provider.then(routeChat, answerJSON(`{"usage":{"prompt_tokens":5,"completion_tokens":5}}`))
		}
		ctx := e.bind(t.Context(), TransactionID("req_42"))
		for _, content := range []string{"a", "b", "c"} {
			res, err := e.post(ctx, t, chatURL, `{"model":"gpt-x","messages":[{"role":"user","content":"`+content+`"}]}`, 0)
			if err != nil {
				t.Fatal(err)
			}
			_ = read(t, res)
		}
		var ids []any
		for _, h := range e.billing.holds(t) {
			ids = append(ids, h["transaction_id"])
		}
		if !reflect.DeepEqual(ids, []any{"req_42", "req_42.2", "req_42.3"}) {
			t.Fatalf("transaction ids: %v", ids)
		}
		long := e.bind(t.Context(), TransactionID(strings.Repeat("x", 119)))
		e.provider.then(routeChat, answerJSON(`{}`))
		res, err := e.post(long, t, chatURL, chatBody, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		if _, err := e.post(long, t, chatURL, `{"model":"gpt-x","messages":[]}`, 0); !errors.Is(err, ErrInvalidBinding) {
			t.Fatalf("an id over 120 characters: %v", err)
		}
	})
}

func TestARefusalIsAnsweredAgainOnTheSDKsRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.billing.then(routeHold, refusal(management.ReasonNotEntitled, "llm_input_tokens"))
		ctx := e.bind(t.Context())
		for retry := range 3 {
			_, err := e.post(ctx, t, chatURL, chatBody, retry)
			var refused *RefusedError
			if !errors.As(err, &refused) || refused.Reason != management.ReasonNotEntitled {
				t.Fatalf("attempt %d: %v", retry, err)
			}
		}
		if n := len(e.billing.holds(t)); n != 1 {
			t.Fatalf("%d holds", n)
		}
		// A new call is asked again.
		res, err := e.post(ctx, t, chatURL, chatBody, 0)
		if err != nil || len(e.billing.holds(t)) != 2 {
			t.Fatalf("a new call: %v, %d holds", err, len(e.billing.holds(t)))
		}
		_ = read(t, res)
	})
}

func TestACallWhileBillingIsDownFollowsOnUnavailable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		down := apiError(http.StatusServiceUnavailable, "unavailable")
		for range billing.DefaultMaxRetries + 1 {
			e.billing.then(routeHold, down)
		}
		ctx := e.bind(t.Context(), TransactionID("txn_down"))
		_, err := e.post(ctx, t, chatURL, chatBody, 0)
		if !errors.Is(err, billing.ErrUnavailable) {
			t.Fatalf("never seen: %v", err)
		}
		e.flush(t)
		rel := e.billing.of(routeReleaseByTransaction)
		if len(rel) != 1 || rel[0].json(t)["transaction_id"] != "txn_down" {
			t.Fatalf("a hold that may have landed was not released: %d", len(rel))
		}
		if _, err := e.post(ctx, t, chatURL, chatBody, 1); !errors.Is(err, billing.ErrUnavailable) || len(e.billing.holds(t)) != billing.DefaultMaxRetries+1 {
			t.Fatalf("the retry: %v, %d holds", err, len(e.billing.holds(t)))
		}

		// Seen allow: the call goes ahead and is recorded once billing
		// answers, one record-only consume per settled line under the id a
		// settle gives it: input is held line 1, output held line 4.
		e.provider.then(routeChat, answerJSON(`{"usage":{"prompt_tokens":5,"completion_tokens":5}}`), answerJSON(`{"usage":{"prompt_tokens":5,"completion_tokens":7}}`))
		res, err := e.post(e.bind(t.Context()), t, chatURL, chatBody, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		for range billing.DefaultMaxRetries + 1 {
			e.billing.then(routeHold, down)
		}
		res, err = e.post(e.bind(t.Context(), TransactionID("txn_late")), t, chatURL, chatBody, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		late := 0
		for _, h := range e.billing.holds(t) {
			if h["transaction_id"] == "txn_late" {
				late++
			}
		}
		if late != billing.DefaultMaxRetries+1 {
			t.Fatalf("%d holds of the call, want only those billing did not answer", late)
		}
		if n := len(e.billing.settles(t)); n != 1 {
			t.Fatalf("%d settles, want only the call billing answered", n)
		}
		attributed := func(m map[string]any) map[string]any {
			m["subject"] = map[string]any{"type": "organization", "id": "org_acme"}
			m["actor"] = map[string]any{"type": "user", "id": "user_alice"}
			m["record_only"], m["event_type"] = true, "llm_call"
			return m
		}
		want := []map[string]any{
			attributed(map[string]any{
				"transaction_id": "txn_late:1", "feature": "llm_input_tokens", "quantity": "5",
				"properties": map[string]any{"provider": "openai", "model": "gpt-x", "request_id": "req_123", "call": true},
			}),
			attributed(map[string]any{
				"transaction_id": "txn_late:4", "feature": "llm_output_tokens", "quantity": "7",
				"properties": map[string]any{"provider": "openai", "model": "gpt-x", "request_id": "req_123"},
			}),
		}
		if got := e.billing.consumes(t); !reflect.DeepEqual(got, want) {
			t.Fatalf("the late write\n%v\nwant\n%v", got, want)
		}
		// Then the hold a lost answer may have left is released.
		rel = e.billing.of(routeReleaseByTransaction)
		if len(rel) != 2 || rel[1].json(t)["transaction_id"] != "txn_late" {
			t.Fatalf("the late write released no hold: %d releases", len(rel))
		}
	})
}

func TestUnboundCallsPassThroughOrAreRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		e := newEnv(t, Logger(slog.New(slog.NewTextHandler(&logs, nil))))
		e.provider.then(routeChat, answerJSON(`{}`), answerJSON(`{}`))
		e.provider.then("GET api.openai.test/v1/models", answerJSON(`{}`))
		for range 2 {
			res, err := e.post(t.Context(), t, chatURL, chatBody, 0)
			if err != nil {
				t.Fatal(err)
			}
			_ = read(t, res)
		}
		if n := strings.Count(logs.String(), "sent unmetered: its context has no ai.Bind"); n != 1 || len(e.billing.routes()) != 0 {
			t.Fatalf("%d warnings, %d billing calls", n, len(e.billing.routes()))
		}
		req, _ := http.NewRequestWithContext(e.bind(t.Context()), http.MethodGet, "https://api.openai.test/v1/models", nil)
		res, err := e.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		if len(e.billing.routes()) != 0 {
			t.Fatal("a path not metered was held")
		}

		strict := Transport(e.provider, Strict())
		for ctx, body := range map[context.Context]string{
			t.Context():         chatBody,
			e.bind(t.Context()): `{"messages":[]}`,
		} {
			req, _ = http.NewRequestWithContext(ctx, http.MethodPost, chatURL, strings.NewReader(body))
			var unmetered *UnmeteredError
			if _, err := strict.RoundTrip(req); !errors.As(err, &unmetered) || unmetered.URL != chatURL {
				t.Fatalf("strict: %v", err)
			}
		}
		if len(e.provider.of(routeChat)) != 2 {
			t.Fatal("a strict transport sent a call it could not meter")
		}
	})
}

func TestAnInvalidBindingSendsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		ents := e.bc.Entitlements.FromToken(alice)
		for name, ctx := range map[string]context.Context{
			"no entitlements":  Bind(t.Context(), nil),
			"unknown preset":   Bind(t.Context(), ents, Preset("nope")),
			"a long id":        Bind(t.Context(), ents, TransactionID(strings.Repeat("x", 121))),
			"a space in an id": Bind(t.Context(), ents, TransactionID("req 1")),
			"short ttl":        Bind(t.Context(), ents, HoldTTL(time.Second)),
			"bad count mode":   Bind(t.Context(), ents, CountTokens("sometimes")),
			"negative margin":  Bind(t.Context(), ents, CountMargin(-1)),
			"zero divisor":     Bind(t.Context(), ents, Estimate(0, 10)),
			"zero max output":  Bind(t.Context(), ents, DefaultMaxOutput(0)),
		} {
			if _, err := e.post(ctx, t, chatURL, chatBody, 0); !errors.Is(err, ErrInvalidBinding) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if len(e.billing.routes()) != 0 || len(e.provider.routes()) != 0 {
			t.Fatal("an invalid binding sent a request")
		}
	})
}

func TestOwnFeaturesFoldCachedInputIntoInput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeChat, answerJSON(`{"usage":{"prompt_tokens":100,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":40}}}`))
		ctx := e.bind(t.Context(), Features(FeatureKeys{Input: "tokens_in", Output: "tokens_out"}), HoldTTL(time.Minute), Estimate(1, 0), DefaultMaxOutput(10))
		res, err := e.post(ctx, t, chatURL, `{"model":"m","n":3,"messages":[{"role":"user","content":"abcdef"}]}`, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		hold := e.billing.holds(t)[0]
		// "abcdef", 6 bytes at 1 a token; 3 choices of 10.
		if got := quantities(t, hold); !reflect.DeepEqual(got, map[string]string{"tokens_in": "6", "tokens_out": "30"}) || hold["ttl"] != 60.0 {
			t.Fatalf("hold: %v", hold)
		}
		if lines(t, hold)["tokens_in"]["event_type"] != "llm_call" {
			t.Fatal("a line is not an llm_call")
		}
		if got := quantities(t, e.billing.settles(t)[0]); !reflect.DeepEqual(got, map[string]string{"tokens_in": "100", "tokens_out": "5"}) {
			t.Fatalf("settled: %v", got)
		}
	})
}

func TestACallThatCannotBeMeteredPassesThrough(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeMessages, answerJSON(`{}`))
		e.provider.then("POST api.openai.test/v1/threads/thread_1/messages", answerJSON(`{}`))
		ctx := e.bind(t.Context())
		for _, url := range []string{"https://api.openai.test/v1/threads/thread_1/messages", messagesURL} {
			res, err := e.post(ctx, t, url, `{"role":"user","content":"hi"}`, 0)
			if err != nil {
				t.Fatal(err)
			}
			_ = read(t, res)
		}
		if len(e.billing.routes()) != 0 {
			t.Fatal("a thread's message, or a call without a model, was held")
		}
	})
}

func TestTheRequestsFeatureIsOneACall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeChat, answerJSON(`{"usage":{"prompt_tokens":5,"completion_tokens":0}}`))
		ctx := e.bind(t.Context(), Preset(PresetStarter), Features(FeatureKeys{Requests: "ai_requests"}),
			Properties(map[string]any{"provider": "openrouter"}))
		res, err := e.post(ctx, t, chatURL, chatBody, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		hold := e.billing.holds(t)[0]
		if got := featureOrder(t, hold); !reflect.DeepEqual(got, []string{"llm_input_tokens", "llm_cached_input_tokens", "llm_cache_write_tokens", "llm_output_tokens", "ai_requests"}) {
			t.Fatalf("held: %v", got)
		}
		if p := lines(t, hold)["ai_requests"]["properties"].(map[string]any); p["provider"] != "openrouter" || p["model"] != "gpt-x" {
			t.Fatalf("a gateway's provider: %v", p)
		}
		if got := quantities(t, e.billing.settles(t)[0]); !reflect.DeepEqual(got, map[string]string{"llm_input_tokens": "5", "ai_requests": "1"}) {
			t.Fatalf("settled: %v", got)
		}
	})
}

func TestAKeyPrefixNamesThePresetsKeysAndTheEventTypeAsBillingRendersThem(t *testing.T) {
	for _, prefix := range []string{"acme", "acme_"} {
		t.Run(prefix, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newEnv(t)
				e.provider.then(routeChat, answerJSON(`{"usage":{"prompt_tokens":5,"completion_tokens":2}}`))
				ctx := e.bind(t.Context(), KeyPrefix(prefix), Features(FeatureKeys{Requests: "ai_requests"}), Preset(PresetStarter))
				res, err := e.post(ctx, t, chatURL, chatBody, 0)
				if err != nil {
					t.Fatal(err)
				}
				_ = read(t, res)
				e.flush(t)
				hold := e.billing.holds(t)[0]
				want := []string{"acme_llm_input_tokens", "acme_llm_cached_input_tokens", "acme_llm_cache_write_tokens", "acme_llm_output_tokens", "ai_requests"}
				if got := featureOrder(t, hold); !reflect.DeepEqual(got, want) {
					t.Fatalf("held: %v", got)
				}
				for f, l := range lines(t, hold) {
					if l["event_type"] != "acme_llm_call" {
						t.Fatalf("%s: event type %v", f, l["event_type"])
					}
				}
				if got := quantities(t, e.billing.settles(t)[0]); !reflect.DeepEqual(got, map[string]string{"acme_llm_input_tokens": "5", "acme_llm_output_tokens": "2", "ai_requests": "1"}) {
					t.Fatalf("settled: %v", got)
				}
			})
		})
	}
}

func TestAKeyPrefixLeavesYourOwnFeaturesAsGiven(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeChat, answerJSON(`{"usage":{"prompt_tokens":5,"completion_tokens":2}}`))
		ctx := e.bind(t.Context(), KeyPrefix("acme"), Features(FeatureKeys{Input: "tokens_in", Output: "tokens_out"}))
		res, err := e.post(ctx, t, chatURL, chatBody, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		hold := e.billing.holds(t)[0]
		if got := featureOrder(t, hold); !reflect.DeepEqual(got, []string{"tokens_in", "tokens_out"}) || lines(t, hold)["tokens_in"]["event_type"] != "acme_llm_call" {
			t.Fatalf("held: %v", lines(t, hold))
		}
	})
}

func TestJoinKeyIsBillings(t *testing.T) {
	for _, c := range []struct{ prefix, want string }{
		{"", "llm_call"},
		{"acme", "acme_llm_call"},
		{"acme_", "acme_llm_call"},
		// billing drops one trailing underscore, not all of them.
		{"acme__", "acme__llm_call"},
	} {
		if got := joinKey(c.prefix, "llm_call"); got != c.want {
			t.Errorf("%q: %q, want %q", c.prefix, got, c.want)
		}
	}
}

func TestTheCallIsOnTheFirstLineAboveZero(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		// All of the input read from the cache: no uncached input line.
		e.provider.then(routeChat, answerJSON(`{"usage":{"prompt_tokens":200,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":200}}}`))
		e.provider.then(routeChat, answerJSON(`{"usage":{"prompt_tokens":0,"completion_tokens":0}}`))
		ctx := e.bind(t.Context())
		for _, body := range []string{chatBody, `{"model":"gpt-x","messages":[{"role":"user","content":"b"}]}`} {
			res, err := e.post(ctx, t, chatURL, body, 0)
			if err != nil {
				t.Fatal(err)
			}
			_ = read(t, res)
		}
		e.flush(t)
		settles := e.billing.settles(t)
		if len(settles) != 1 {
			t.Fatalf("%d settles", len(settles))
		}
		cached := lines(t, settles[0])["llm_cached_input_tokens"]["properties"].(map[string]any)
		if featureOrder(t, settles[0])[0] != "llm_cached_input_tokens" || cached["call"] != true || callLines(t, settles[0]) != 1 {
			t.Fatalf("settled: %v", lines(t, settles[0]))
		}
		// A call that recorded no tokens is no call: released, not settled.
		if n := len(e.billing.releases()); n != 1 {
			t.Fatalf("%d releases", n)
		}
	})
}

func TestACallWithNoTokensIsReleasedItsRequestLineIncluded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.provider.then(routeChat, answerJSON(`{"usage":{"prompt_tokens":0,"completion_tokens":0}}`))
		res, err := e.post(e.bind(t.Context(), Preset(PresetStarter), Features(FeatureKeys{Requests: "ai_requests"})), t, chatURL, chatBody, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		if len(e.billing.settles(t)) != 0 || len(e.billing.releases()) != 1 {
			t.Fatalf("%d settles, %d releases", len(e.billing.settles(t)), len(e.billing.releases()))
		}
	})
}

func TestTheMarkerGoesOnTheLineThatTakesHoldLineOne(t *testing.T) {
	cases := map[string]struct {
		features FeatureKeys
		usage    string
		settled  []string // the settle's features, in order
		marked   int      // the settle line marked
	}{
		// Billing gives the t line held line 1 and its marker: it alone is marked.
		"input zero, cached, output of input's feature": {
			FeatureKeys{Input: "t", CachedInput: "c", Output: "t"},
			`{"usage":{"prompt_tokens":5,"completion_tokens":4,"prompt_tokens_details":{"cached_tokens":5}}}`,
			[]string{"c", "t"}, 1,
		},
		"input zero, output of input's feature": {
			FeatureKeys{Input: "t", Output: "t"},
			`{"usage":{"prompt_tokens":0,"completion_tokens":4}}`,
			[]string{"t"}, 0,
		},
		"input zero, features apart": {
			FeatureKeys{Input: "t", CachedInput: "c", Output: "o"},
			`{"usage":{"prompt_tokens":5,"completion_tokens":4,"prompt_tokens_details":{"cached_tokens":5}}}`,
			[]string{"c", "o"}, 0,
		},
		"input above zero": {
			FeatureKeys{Input: "t", CachedInput: "c", Output: "t"},
			`{"usage":{"prompt_tokens":8,"completion_tokens":4,"prompt_tokens_details":{"cached_tokens":5}}}`,
			[]string{"t", "c", "t"}, 0,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newEnv(t)
				e.provider.then(routeChat, answerJSON(c.usage))
				res, err := e.post(e.bind(t.Context(), Features(c.features), Properties(map[string]any{"call": "mine"})), t, chatURL, chatBody, 0)
				if err != nil {
					t.Fatal(err)
				}
				_ = read(t, res)
				e.flush(t)
				hold := e.billing.holds(t)[0]
				for i, l := range hold["lines"].([]any) {
					// A caller's own call property is dropped.
					if call := l.(map[string]any)["properties"].(map[string]any)["call"]; (i == 0) != (call == true) || (i > 0 && call != nil) {
						t.Fatalf("the hold's marker: %v", hold["lines"])
					}
				}
				settle := e.billing.settles(t)[0]
				if got := featureOrder(t, settle); !reflect.DeepEqual(got, c.settled) {
					t.Fatalf("settled: %v", got)
				}
				marked := settle["lines"].([]any)[c.marked].(map[string]any)["properties"].(map[string]any)
				if marked["call"] != true || callLines(t, settle) != 1 {
					t.Fatalf("marked: %v", settle["lines"])
				}
			})
		})
	}
}

func TestAKeyPrefixBillingWouldRefuseIsAnInvalidBinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		for _, prefix := range []string{"Acme", "1acme", "_acme", "acme-co", "abcdefghijklmnopq"} {
			_, err := e.post(e.bind(t.Context(), KeyPrefix(prefix)), t, chatURL, chatBody, 0)
			if !errors.Is(err, ErrInvalidBinding) {
				t.Fatalf("%q: %v", prefix, err)
			}
		}
		for _, prefix := range []string{"", "a", "acme_", "abcdefghijklmnop", "a1__"} {
			if b := bindingFrom(e.bind(t.Context(), KeyPrefix(prefix))); b.err != nil {
				t.Fatalf("%q: %v", prefix, b.err)
			}
		}
		if len(e.billing.routes()) != 0 || len(e.provider.of(routeChat)) != 0 {
			t.Fatal("an invalid binding sent something")
		}
	})
}

func TestACount405IsNotAskedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.billing.then(routeHold, e.billing.nearLimit(), e.billing.nearLimit())
		e.provider.then(routeTokenCount, apiError(http.StatusMethodNotAllowed, "method_not_allowed"))
		e.provider.then(routeMessages, answerJSON(`{"usage":{"input_tokens":1,"output_tokens":1}}`), answerJSON(`{"usage":{"input_tokens":1,"output_tokens":1}}`))
		ctx := e.bind(t.Context())
		for range 2 {
			res, err := e.post(ctx, t, messagesURL, messagesBody, 0)
			if err != nil {
				t.Fatal(err)
			}
			_ = read(t, res)
		}
		if n := len(e.provider.of(routeTokenCount)); n != 1 {
			t.Fatalf("%d counts", n)
		}
	})
}

func TestAReplayOfAClosedTransactionIsSentAndNotPaidAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.billing.then(routeHold, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{
				"object": "entitlement_hold", "allowed": true, "replayed": true, "warnings": []any{}, "on_unavailable": map[string]string{},
				"hold": map[string]any{"hold_id": "hold_9", "status": "settled", "lines": []any{}},
			})
		})
		e.provider.then(routeChat, answerJSON(`{"usage":{"prompt_tokens":5,"completion_tokens":5}}`))
		res, err := e.post(e.bind(t.Context(), TransactionID("req_1")), t, chatURL, chatBody, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = read(t, res)
		e.flush(t)
		if len(e.billing.settles(t)) != 0 || len(e.billing.releases()) != 0 {
			t.Fatal("a settled transaction was settled again")
		}
	})
}

func TestTheRefusalReachesTheCallerThroughAnSDKsWrapping(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		e.billing.then(routeHold, refusal(management.ReasonBalanceExhausted, "llm_input_tokens"))
		req, _ := http.NewRequestWithContext(e.bind(t.Context()), http.MethodPost, chatURL, strings.NewReader(chatBody))
		_, err := e.hc.Do(req) // a *url.Error, as an SDK's HTTP client answers it
		var refused *RefusedError
		if !errors.As(err, &refused) || refused.Reason != management.ReasonBalanceExhausted {
			t.Fatalf("err: %v", err)
		}
	})
}
