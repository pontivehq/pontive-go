package mcpsdk_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/internal/testissuer"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
	"github.com/pontivehq/pontive-go/resourceserver/mcpsdk"
	"github.com/pontivehq/pontive-go/transactions"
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
	case r.URL.Path == "/v1/transactions/authorize":
		var d map[string]any
		_ = json.Unmarshal(body, &d)
		h.decisions = append(h.decisions, d)
		answer, status = consumed, http.StatusOK
		if len(h.answers) > 0 {
			answer, h.answers = h.answers[0], h.answers[1:]
		}
		if rest, ok := strings.CutPrefix(answer, "422 "); ok {
			answer, status = rest, http.StatusUnprocessableEntity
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
	d    *transactions.Client
	url  string
	ran  []string
	mu   sync.Mutex
}

// newPaidFixture serves an MCP server whose tools pay and summarize are
// decided by ToolTransactions: pay consumes, summarize holds, and settles
// what its arguments name. withTransactionID maps each call's txn
// argument as its transaction id.
func newPaidFixture(t *testing.T, stateless, withTransactionID, scoped bool) *paidFixture {
	t.Helper()
	f := &paidFixture{is: testissuer.New(t), host: &decisionsHost{}}
	cfg := resourceserver.Config{Issuers: []string{f.is.URL}, Resource: resource}
	if scoped {
		// ToolScopes before the decisions, as their docs say to mount them;
		// its gate asks the authz host nothing for a tool no approval scope
		// reaches, and its continuation key is the credential's.
		cfg.Scopes = []resourceserver.Scope{{Key: "invoices:pay", Tools: []resourceserver.Tool{{Name: "pay"}}}}
		cfg.Approvals = &resourceserver.Approvals{Credential: pontive.SecretKey("pontive_sk_us_test"), AuthzURL: "http://127.0.0.1:1", APIID: "api_1"}
	}
	rs, err := resourceserver.New(cfg)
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
	f.d, err = transactions.New(transactions.Config{Management: mc, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.d.Close(context.Background()) })

	server := mcp.NewServer(&mcp.Implementation{Name: "acme-reports", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "pay"}, func(ctx context.Context, req *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		f.record("pay")
		if transactions.DecisionFrom(ctx) == nil {
			return nil, nil, errorText("pay ran without its decision")
		}
		if req.Params.RequestState != "" || req.Params.InputResponses != nil {
			return nil, nil, errorText("pay saw the approval's answer")
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "paid"}}}, nil, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "broken"}, func(context.Context, *mcp.CallToolRequest, map[string]any) (*mcp.CallToolResult, any, error) {
		f.record("broken")
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "broken ran"}}}, nil, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "fixable"}, func(context.Context, *mcp.CallToolRequest, map[string]any) (*mcp.CallToolResult, any, error) {
		f.record("fixable")
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "fixable ran"}}}, nil, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "summarize"}, func(ctx context.Context, req *mcp.CallToolRequest, args map[string]any) (*mcp.CallToolResult, any, error) {
		f.record("summarize")
		h := transactions.HoldFrom(ctx)
		if h == nil {
			return nil, nil, errorText("summarize ran without its hold")
		}
		switch args["outcome"] {
		case "settle":
			if err := h.Settle(transactions.SettleLine{Feature: "ai_credits", Quantity: "17"}); err != nil {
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
		s, _ := args["txn"].(string)
		return s
	}
	if scoped {
		server.AddReceivingMiddleware(mcpsdk.ToolScopes(rs))
	}
	server.AddReceivingMiddleware(mcpsdk.ToolTransactions(f.d, map[string]mcpsdk.ToolTransaction{
		"pay": {Consume: func(call *mcp.CallToolRequest) (transactions.ConsumeRequest, error) {
			return transactions.ConsumeRequest{
				Permission: "invoice_pay", Resource: transactions.Resource{Type: "invoice", ID: "res_inv42"},
				Feature: "ai_credits", Quantity: "1", TransactionID: key(call),
			}, nil
		}},
		"broken": {Consume: func(*mcp.CallToolRequest) (transactions.ConsumeRequest, error) {
			return transactions.ConsumeRequest{}, errorText("the ledger at 10.0.0.7 is locked")
		}},
		"fixable": {Consume: func(*mcp.CallToolRequest) (transactions.ConsumeRequest, error) {
			return transactions.ConsumeRequest{}, &transactions.CallerError{Message: "call again with an invoice_id argument", Err: errorText("the ledger at 10.0.0.7 has no row")}
		}},
		"summarize": {Hold: func(call *mcp.CallToolRequest) (transactions.HoldRequest, error) {
			return transactions.HoldRequest{
				Permission: "document_read", Resource: transactions.Resource{Type: "document", ID: "res_doc1"},
				Lines: []transactions.Line{{Feature: "ai_credits", Quantity: "50", EventType: "tool_call"}}, TransactionID: key(call),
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
	return f.connectEliciting(t, stateless, "", nil)
}

// connectEliciting is a client declaring URL-mode elicitation when answer
// is set, answering it so and noting each request in elicited.
func (f *paidFixture) connectEliciting(t *testing.T, stateless bool, answer string, elicited *[]*mcp.ElicitParams) *mcp.ClientSession {
	t.Helper()
	token := f.is.AccessToken(resource, testissuer.Claims{"org_id": "org_acme", "act": map[string]any{"sub": "agt_1"}, "scope": "openid invoices:pay"})
	version := legacy
	if stateless {
		version = ""
	}
	opts := &mcp.ClientOptions{}
	if answer != "" {
		var mu sync.Mutex
		opts.Capabilities = &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{URL: &mcp.URLElicitationCapabilities{}}}
		opts.ElicitationHandler = func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			mu.Lock()
			*elicited = append(*elicited, req.Params)
			mu.Unlock()
			return &mcp.ElicitResult{Action: answer}, nil
		}
	}
	transport := &mcp.StreamableClientTransport{Endpoint: f.url, HTTPClient: &http.Client{Transport: bearerTransport{token}}, MaxRetries: -1}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1.0.0"}, opts).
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

func TestToolTransactionsConsumeBeforeTheToolRuns(t *testing.T) {
	f := newPaidFixture(t, false, false, false)
	s := f.connect(t, false)
	if text, isError := callTool(t, s, "pay", nil); isError || text != "paid" {
		t.Fatalf("an allowed call: %v %q", isError, text)
	}
	sent := f.host.sent()
	if len(sent) != 1 {
		t.Fatalf("%d decisions", len(sent))
	}
	// pontive-spec 56 §6.2: the session id's hash, the first 32 hex
	// characters of its SHA-256, and the call's JSON-RPC id.
	tx, _ := sent[0]["transaction_id"].(string)
	h, id, ok := strings.Cut(tx, ":")
	sum := sha256.Sum256([]byte(s.ID()))
	if !ok || s.ID() == "" || h != hex.EncodeToString(sum[:16]) || id == "" {
		t.Fatalf("the transaction id %q is not the session id's hash and the call's id", tx)
	}
	appr, _ := sent[0]["approval"].(map[string]any)
	if sent[0]["mode"] != "consume" || appr["summary"] != "Call pay" || appr["details_digest"] == "" || sent[0]["token"] == "" {
		t.Fatalf("the decision sent %v", sent[0])
	}
	// pontive-spec 58 §12 findings 1, 2: the call is the tool's name and
	// arguments, none digested as {}, and the audience the API's resource.
	if want := digest(t, "pay", nil); sent[0]["call_digest"] != want || sent[0]["audience"] != resource {
		t.Fatalf("call_digest %v and audience %v, want %s and %s", sent[0]["call_digest"], sent[0]["audience"], want, resource)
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

// A call its builder cannot make a decision of is a tool error in the same
// words whatever the builder said, which is logged, never sent.
func TestToolTransactionsKeepTheBuildersErrorFromTheClient(t *testing.T) {
	f := newPaidFixture(t, false, false, false)
	s := f.connect(t, false)
	text, isError := callTool(t, s, "broken", nil)
	if !isError || text != `The tool "broken" was not run: it could not be decided as sent.` || f.runs() != 0 || len(f.host.sent()) != 0 {
		t.Fatalf("a builder's error: %v %q, ran %d, %d decisions", isError, text, f.runs(), len(f.host.sent()))
	}
}

// A call its builder or the SDK finds the client can fix is a tool error
// saying what to change, never with an error's text.
func TestToolTransactionsSayWhatTheClientCanFix(t *testing.T) {
	f := newPaidFixture(t, true, false, false)
	s := f.connect(t, true)
	for _, c := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"fixable", nil, `The tool "fixable" was not run: it could not be decided: call again with an invoice_id argument.`},
		{"pay", map[string]any{"idempotency_key": strings.Repeat("k", 129)},
			`The tool "pay" was not run: it could not be decided: the call's transaction id is invalid; call again with an idempotency_key argument of 1 to 128 printable ASCII characters.`},
		{"pay", map[string]any{"idempotency_key": "kéy"},
			`The tool "pay" was not run: it could not be decided: the call's transaction id is invalid; call again with an idempotency_key argument of 1 to 128 printable ASCII characters.`},
		{"summarize", map[string]any{"idempotency_key": "key\n1"},
			`The tool "summarize" was not run: it could not be decided: the call's transaction id is invalid; call again with an idempotency_key argument of 1 to 128 printable ASCII characters.`},
	} {
		if text, isError := callTool(t, s, c.tool, c.args); !isError || text != c.want {
			t.Errorf("%s %v: %v %q", c.tool, c.args, isError, text)
		}
	}
	if f.runs() != 0 || len(f.host.sent()) != 0 {
		t.Fatalf("ran %d, %d decisions", f.runs(), len(f.host.sent()))
	}
}

func TestToolTransactionsOnAStatelessServerNeedATransactionID(t *testing.T) {
	f := newPaidFixture(t, true, false, false)
	s := f.connect(t, true)
	const refused = `The tool "pay" was not run: it has no transaction id (transaction_id_required); call again with an idempotency_key argument.`
	if text, isError := callTool(t, s, "pay", map[string]any{"invoice_id": "INV-1"}); !isError || text != refused || len(f.host.sent()) != 0 || f.runs() != 0 {
		t.Fatalf("no session id: %v %q", isError, text)
	}
	// An idempotency_key that is not a string is none.
	if text, isError := callTool(t, s, "pay", map[string]any{"idempotency_key": 42}); !isError || text != refused || len(f.host.sent()) != 0 {
		t.Fatalf("a number idempotency_key: %v %q", isError, text)
	}

	// pontive-spec 58 §12 finding 3: the idempotency_key argument, read by
	// default, and the digest of the arguments it is one of.
	args := map[string]any{"invoice_id": "INV-1", "idempotency_key": "key_1"}
	if text, isError := callTool(t, s, "pay", args); isError || text != "paid" {
		t.Fatalf("the idempotency_key argument: %v %q", isError, text)
	}
	if sent := f.host.sent()[0]; sent["transaction_id"] != "key_1" || sent["call_digest"] != digest(t, "pay", args) {
		t.Fatalf("the decision sent %v", sent)
	}

	// The map's transaction id wins over the argument.
	f = newPaidFixture(t, true, true, false)
	s = f.connect(t, true)
	if text, isError := callTool(t, s, "pay", map[string]any{"txn": "mapped_1", "idempotency_key": "key_1"}); isError || text != "paid" {
		t.Fatalf("the builder's transaction id: %v %q", isError, text)
	}
	if tx := f.host.sent()[0]["transaction_id"]; tx != "mapped_1" {
		t.Fatalf("the transaction id %v", tx)
	}
}

func TestToolTransactionsReadTheIdempotencyKeyBeforeTheSession(t *testing.T) {
	f := newPaidFixture(t, false, false, false)
	f.host.answers = []string{held}
	s := f.connect(t, false)
	callTool(t, s, "pay", map[string]any{"idempotency_key": "key_1"})
	callTool(t, s, "summarize", map[string]any{"idempotency_key": "key_2", "outcome": "settle"})
	sent := f.host.sent()
	if len(sent) != 2 || sent[0]["transaction_id"] != "key_1" || sent[1]["transaction_id"] != "key_2" {
		t.Fatalf("the decisions sent %v", sent)
	}
	if want := digest(t, "summarize", map[string]any{"idempotency_key": "key_2", "outcome": "settle"}); sent[1]["call_digest"] != want || sent[1]["audience"] != resource {
		t.Fatalf("the hold's decision sent %v", sent[1])
	}
}

// pontive-spec 58 §12 finding 1: a key billing will not replay is a tool
// error saying the call was not run and needs a new key.
func TestToolTransactionsAnswerTheReplayRefusals(t *testing.T) {
	f := newPaidFixture(t, false, false, false)
	f.host.answers = []string{
		`422 {"error":{"type":"validation_error","code":"idempotency_key_reused","message":"the call_digest differs"}}`,
		`422 {"error":{"type":"validation_error","code":"idempotency_key_exhausted","message":"replayed 3 times"}}`,
	}
	s := f.connect(t, false)
	for _, want := range []string{
		`The tool "pay" was not run: its idempotency key was already used for a different call (idempotency_key_reused); call again with a new key.`,
		`The tool "pay" was not run: its idempotency key can no longer be replayed (idempotency_key_exhausted); call again with a new key.`,
	} {
		if text, isError := callTool(t, s, "pay", map[string]any{"idempotency_key": "key_1"}); !isError || text != want || f.runs() != 0 {
			t.Fatalf("%v %q, ran %d; want %q", isError, text, f.runs(), want)
		}
	}
}

// digest is a tool call's call_digest.
func digest(t *testing.T, name string, args map[string]any) string {
	t.Helper()
	d, err := transactions.Call{Name: name, Arguments: args}.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestToolTransactionsCloseTheHoldTheToolLeftOpen(t *testing.T) {
	f := newPaidFixture(t, false, false, false)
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

// pontive-spec 56 §6.2: a decision's approval is asked for by URL-mode
// elicitation, as ToolScopes asks for its gate's, then decided again with
// the same transaction id. MCP 2025-11-25 elicits during the call; 2026-07-28
// answers input required, and the client's retry carries the answer.
func TestToolTransactionsElicitTheApprovalThenDecideAgain(t *testing.T) {
	for _, c := range []struct{ stateless, scoped bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		stateless := c.stateless
		f := newPaidFixture(t, stateless, stateless, c.scoped)
		f.host.answers = []string{needsApproval, consumed}
		var elicited []*mcp.ElicitParams
		s := f.connectEliciting(t, stateless, "accept", &elicited)
		args := map[string]any{"txn": "key_1"}
		if text, isError := callTool(t, s, "pay", args); isError || text != "paid" || f.runs() != 1 {
			t.Fatalf("%+v: %v %q, ran %d", c, isError, text, f.runs())
		}
		if len(elicited) != 1 || elicited[0].Mode != "url" || elicited[0].URL != approvalURL || elicited[0].ElicitationID != "apr_1" {
			t.Fatalf("stateless %v: elicited %+v", stateless, elicited)
		}
		sent := f.host.sent()
		if len(sent) != 2 || sent[0]["transaction_id"] != sent[1]["transaction_id"] || !reflect.DeepEqual(sent[0], sent[1]) {
			t.Fatalf("stateless %v: the decision was not asked again as it was: %v", stateless, sent)
		}
	}
}

func TestToolTransactionsFallBackToTheToolErrorWhenTheApprovalWaits(t *testing.T) {
	for _, stateless := range []bool{false, true} {
		// The person has not approved by the time the client answers: the
		// retry is not elicited again, and its tool error names the page.
		f := newPaidFixture(t, stateless, stateless, false)
		f.host.answers = []string{needsApproval, needsApproval}
		var elicited []*mcp.ElicitParams
		s := f.connectEliciting(t, stateless, "accept", &elicited)
		text, isError := callTool(t, s, "pay", map[string]any{"txn": "key_1"})
		if !isError || !strings.Contains(text, approvalURL) || f.runs() != 0 || len(elicited) != 1 || len(f.host.sent()) != 2 {
			t.Fatalf("stateless %v: %v %q, ran %d, elicited %d, decided %d", stateless, isError, text, f.runs(), len(elicited), len(f.host.sent()))
		}

		// A client that declines the page is not asked twice. On 2026-07-28
		// its retry is decided again, as ToolScopes checks its gate's again.
		f = newPaidFixture(t, stateless, stateless, false)
		f.host.answers = []string{needsApproval, needsApproval}
		elicited = nil
		s = f.connectEliciting(t, stateless, "decline", &elicited)
		text, isError = callTool(t, s, "pay", map[string]any{"txn": "key_1"})
		decided := 1
		if stateless {
			decided = 2
		}
		if !isError || !strings.Contains(text, approvalURL) || f.runs() != 0 || len(elicited) != 1 || len(f.host.sent()) != decided {
			t.Fatalf("stateless %v, declined: %v %q, ran %d, elicited %d, decided %d", stateless, isError, text, f.runs(), len(elicited), len(f.host.sent()))
		}
	}
}
