package mcpsdk_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/decisions"
	"github.com/pontivehq/pontive-go/internal/testissuer"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
	"github.com/pontivehq/pontive-go/resourceserver/mcpsdk"
)

const (
	consumed = `{"object":"decision","allowed":true,"transaction_id":"txn","customer_id":null,"principal":{"sub":"user_alice"},
		"authorization":{"allowed":true},"entitlement":{"object":"entitlement_consumption","allowed":true,"event_id":"usage_1","on_unavailable":"deny","replayed":false,"warnings":[]}}`
	held = `{"object":"decision","allowed":true,"transaction_id":"txn","customer_id":"cus_acme","principal":{"sub":"user_alice"},
		"authorization":{"allowed":true},"entitlement":{"object":"entitlement_hold","allowed":true,"near_limit":false,"replayed":false,"warnings":[],
		"hold":{"hold_id":"hold_1","status":"held","expires_at":"2099-01-01T00:00:00Z","lines":[{"feature":"ai_credits","quantity":"50","event_type":"tool_call","properties":{}}]}}}`
	exhausted = `{"object":"decision","allowed":false,"refused_by":"entitlement","reason":"balance_exhausted","transaction_id":"txn","principal":{"sub":"user_alice"},
		"authorization":{"allowed":true},"entitlement":{"object":"entitlement_consumption","allowed":false,"reason":"balance_exhausted","replayed":false,"warnings":[]}}`
	needsApproval = `{"object":"decision","allowed":false,"refused_by":"approval","reason":"approval_required","transaction_id":"txn","principal":{"sub":"user_alice"},
		"authorization":{"allowed":false,"reason":"approval_required","approval_request":{"id":"apr_1","status":"pending","url":"` + approvalURL + `","expires_at":"2099-01-01T00:00:00Z","retry_after":5}}}`
)

// decisionsHost plays the authz host's decision and hold routes: decisions
// answered in order, consumed once they run out.
type decisionsHost struct {
	mu        sync.Mutex
	answers   []string
	decisions []map[string]any
	settles   []string
	releases  int
}

func (h *decisionsHost) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	defer h.mu.Unlock()
	answer := `{"error":{"code":"route_not_found","message":"no"}}`
	status := http.StatusNotFound
	switch {
	case r.URL.Path == "/v1/decisions":
		var d map[string]any
		_ = json.Unmarshal(body, &d)
		h.decisions = append(h.decisions, d)
		answer, status = consumed, http.StatusOK
		if len(h.answers) > 0 {
			answer, h.answers = h.answers[0], h.answers[1:]
		}
	case strings.HasSuffix(r.URL.Path, "/settle"):
		h.settles = append(h.settles, string(body))
		answer, status = `{"object":"hold_settlement","hold":{"object":"hold","id":"hold_1","status":"settled"},"event_ids":["usage_1"]}`, http.StatusOK
	case strings.HasSuffix(r.URL.Path, "/release"):
		h.releases++
		answer, status = `{"object":"hold","id":"hold_1","status":"released"}`, http.StatusOK
	}
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	rec.WriteHeader(status)
	_, _ = io.WriteString(rec, answer)
	return rec.Result(), nil
}

func (h *decisionsHost) sent() []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]map[string]any(nil), h.decisions...)
}

type paidFixture struct {
	is   *testissuer.Issuer
	host *decisionsHost
	d    *decisions.Client
	url  string
	ran  []string
	mu   sync.Mutex
}

// newPaidFixture serves an MCP server whose tools pay and summarize are
// decided by ToolDecisions: pay consumes, summarize holds, and settles
// what its arguments name.
func newPaidFixture(t *testing.T, stateless bool, withTransactionID bool) *paidFixture {
	t.Helper()
	f := &paidFixture{is: testissuer.New(t), host: &decisionsHost{}}
	rs, err := resourceserver.New(resourceserver.Config{Issuers: []string{f.is.URL}, Resource: resource})
	if err != nil {
		t.Fatal(err)
	}
	mc, err := management.New(management.Config{
		Credential: pontive.SecretKey("pontive_sk_us_test"), ManagementURL: "https://api.us.pontive.com",
		HTTPClient: &http.Client{Transport: f.host}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.d, err = decisions.New(decisions.Config{Management: mc, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.d.Close(context.Background()) })

	server := mcp.NewServer(&mcp.Implementation{Name: "acme-reports", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "pay"}, func(ctx context.Context, req *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		f.record("pay")
		if decisions.DecisionFrom(ctx) == nil {
			return nil, nil, errorText("pay ran without its decision")
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "paid"}}}, nil, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "summarize"}, func(ctx context.Context, req *mcp.CallToolRequest, args map[string]any) (*mcp.CallToolResult, any, error) {
		f.record("summarize")
		h := decisions.HoldFrom(ctx)
		if h == nil {
			return nil, nil, errorText("summarize ran without its hold")
		}
		switch args["outcome"] {
		case "settle":
			if err := h.Settle(decisions.SettleLine{Feature: "ai_credits", Quantity: "17"}); err != nil {
				return nil, nil, err
			}
		case "fail":
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "the model failed"}}, IsError: true}, nil, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "summarized"}}}, nil, nil
	})
	key := func(call *mcp.CallToolRequest) string {
		if !withTransactionID {
			return ""
		}
		var args map[string]any
		_ = json.Unmarshal(call.Params.Arguments, &args)
		s, _ := args["idempotency_key"].(string)
		return s
	}
	server.AddReceivingMiddleware(mcpsdk.ToolDecisions(f.d, map[string]mcpsdk.ToolDecision{
		"pay": {Consume: func(call *mcp.CallToolRequest) (decisions.ConsumeRequest, error) {
			return decisions.ConsumeRequest{
				Permission: "invoice_pay", Resource: decisions.Resource{Type: "invoice", ID: "res_inv42"},
				Feature: "ai_credits", Quantity: "1", TransactionID: key(call),
			}, nil
		}},
		"summarize": {Hold: func(call *mcp.CallToolRequest) (decisions.HoldRequest, error) {
			return decisions.HoldRequest{
				Permission: "document_read", Resource: decisions.Resource{Type: "document", ID: "res_doc1"},
				Lines: []decisions.Line{{Feature: "ai_credits", Quantity: "50", EventType: "tool_call"}}, TransactionID: key(call),
			}, nil
		}},
	}))

	transport := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: stateless})
	srv := httptest.NewServer(mcpsdk.Bearer(rs)(transport))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

type errorText string

func (e errorText) Error() string { return string(e) }

func (f *paidFixture) record(tool string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ran = append(f.ran, tool)
}

func (f *paidFixture) runs() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.ran)
}

func (f *paidFixture) connect(t *testing.T, stateless bool) *mcp.ClientSession {
	t.Helper()
	token := f.is.AccessToken(resource, testissuer.Claims{"org_id": "org_acme", "act": map[string]any{"sub": "agt_1"}})
	version := legacy
	if stateless {
		version = ""
	}
	transport := &mcp.StreamableClientTransport{Endpoint: f.url, HTTPClient: &http.Client{Transport: bearerTransport{token}}, MaxRetries: -1}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1.0.0"}, nil).
		Connect(context.Background(), transport, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func callTool(t *testing.T, s *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	return res.Content[0].(*mcp.TextContent).Text, res.IsError
}

func TestToolDecisionsConsumeBeforeTheToolRuns(t *testing.T) {
	f := newPaidFixture(t, false, false)
	s := f.connect(t, false)
	if text, isError := callTool(t, s, "pay", nil); isError || text != "paid" {
		t.Fatalf("an allowed call: %v %q", isError, text)
	}
	sent := f.host.sent()
	if len(sent) != 1 {
		t.Fatalf("%d decisions", len(sent))
	}
	tx, _ := sent[0]["transaction_id"].(string)
	session, id, ok := strings.Cut(tx, ":")
	if !ok || session == "" || session != s.ID() || id == "" {
		t.Fatalf("the transaction id %q is not the session's id and the call's", tx)
	}
	appr, _ := sent[0]["approval"].(map[string]any)
	if sent[0]["mode"] != "consume" || appr["summary"] != "Call pay" || appr["details_digest"] == "" || sent[0]["token"] == "" {
		t.Fatalf("the decision sent %v", sent[0])
	}

	// A second call is another transaction.
	callTool(t, s, "pay", nil)
	if tx2 := f.host.sent()[1]["transaction_id"]; tx2 == tx {
		t.Fatal("two calls shared a transaction id")
	}

	// A refusal is a tool error naming the reason, and the tool never runs.
	f.host.mu.Lock()
	f.host.answers = []string{exhausted, needsApproval}
	f.host.mu.Unlock()
	if text, isError := callTool(t, s, "pay", nil); !isError || text != `The tool "pay" was not run: the balance for ai_credits is used up.` || f.runs() != 2 {
		t.Fatalf("an entitlement refusal: %v %q, ran %d", isError, text, f.runs())
	}
	if text, isError := callTool(t, s, "pay", nil); !isError || !strings.Contains(text, approvalURL) || f.runs() != 2 {
		t.Fatalf("an approval: %v %q, ran %d", isError, text, f.runs())
	}
}

func TestToolDecisionsOnAStatelessServerNeedATransactionID(t *testing.T) {
	f := newPaidFixture(t, true, false)
	s := f.connect(t, true)
	if text, isError := callTool(t, s, "pay", nil); !isError || !strings.Contains(text, "TransactionID") || len(f.host.sent()) != 0 || f.runs() != 0 {
		t.Fatalf("no session id: %v %q", isError, text)
	}

	f = newPaidFixture(t, true, true)
	s = f.connect(t, true)
	if text, isError := callTool(t, s, "pay", map[string]any{"idempotency_key": "key_1"}); isError || text != "paid" {
		t.Fatalf("the builder's transaction id: %v %q", isError, text)
	}
	if tx := f.host.sent()[0]["transaction_id"]; tx != "key_1" {
		t.Fatalf("the transaction id %v", tx)
	}
}

func TestToolDecisionsCloseTheHoldTheToolLeftOpen(t *testing.T) {
	f := newPaidFixture(t, false, false)
	f.host.answers = []string{held, held, held}
	s := f.connect(t, false)
	for _, outcome := range []string{"settle", "fail", "nothing"} {
		if _, isError := callTool(t, s, "summarize", map[string]any{"outcome": outcome}); isError != (outcome == "fail") {
			t.Fatalf("%s: isError %v", outcome, isError)
		}
	}
	if err := f.d.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.host.mu.Lock()
	defer f.host.mu.Unlock()
	if len(f.host.settles) != 2 || !strings.Contains(f.host.settles[0], `"17"`) || !strings.Contains(f.host.settles[1], `"50"`) || f.host.releases != 1 {
		t.Fatalf("settles %v, releases %d", f.host.settles, f.host.releases)
	}
	if f.host.decisions[0]["mode"] != "hold" {
		t.Fatalf("the decision sent %v", f.host.decisions[0])
	}
}
