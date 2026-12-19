package mcpsdk_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/internal/testissuer"
	"github.com/pontivehq/pontive-go/resourceserver"
	"github.com/pontivehq/pontive-go/resourceserver/mcpsdk"
)

const (
	resource    = "https://mcp.acme.test/mcp"
	approvalURL = "https://acme.auth.us.pontive.test/approve?approval_request=apr_1"
	legacy      = "2025-11-25"
)

var required = map[string]any{"decision": false, "context": map[string]any{
	"reason":           "approval_required",
	"approval_request": map[string]any{"id": "apr_1", "status": "pending", "url": approvalURL, "retry_after": 5},
}}

// authzHost plays the authz host's evaluation route: answers in order,
// allowed once they run out.
type authzHost struct {
	mu      sync.Mutex
	answers []map[string]any
	bodies  []map[string]any
}

func (h *authzHost) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.bodies = append(h.bodies, body)
	answer := map[string]any{"decision": true}
	if len(h.answers) > 0 {
		answer, h.answers = h.answers[0], h.answers[1:]
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(answer)
}

func (h *authzHost) contexts() []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []map[string]any
	for _, b := range h.bodies {
		c, _ := b["context"].(map[string]any)
		out = append(out, c)
	}
	return out
}

type fixture struct {
	is      *testissuer.Issuer
	authz   *authzHost
	rs      *resourceserver.ResourceServer
	url     string
	version string

	mu    sync.Mutex
	calls []*mcp.CallToolParamsRaw
	// interactions are what the calendar tools return, one per run, in
	// order: an error, or nil to answer; nil once they run out.
	interactions []error
}

// nextInteraction records a calendar tool's run and is what it returns.
func (f *fixture) nextInteraction(params *mcp.CallToolParamsRaw) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, params)
	if len(f.interactions) == 0 {
		return nil
	}
	err := f.interactions[0]
	f.interactions = f.interactions[1:]
	return err
}

// newFixture serves an MCP server gated by ToolScopes behind chain, to
// clients on protocol version: legacy, or "" for 2026-07-28, which the SDK
// serves statelessly only.
func newFixture(t *testing.T, version string, withCredential bool, chain func(*resourceserver.ResourceServer, http.Handler) http.Handler) *fixture {
	t.Helper()
	f := &fixture{is: testissuer.New(t), authz: &authzHost{}, version: version}
	authz := httptest.NewServer(f.authz)
	t.Cleanup(authz.Close)
	cfg := resourceserver.Config{
		Issuers:  []string{f.is.URL},
		Resource: resource,
		Scopes: []resourceserver.Scope{
			{Key: "files:read", Tools: []resourceserver.Tool{{Name: "read_file"}, {Name: "read_calendar"}, {Name: "raw_calendar"}}},
			{Key: "files:write", Tools: []resourceserver.Tool{{Name: "write_file", Title: "Write a file"}, {Name: "deploy"}, {Name: "book_meeting"}}},
		},
	}
	if withCredential {
		cfg.Approvals = &resourceserver.Approvals{Credential: pontive.SecretKey("pontive_sk_us_test"), AuthzURL: authz.URL, APIID: "api_1"}
	} else {
		cfg.Approvals = &resourceserver.Approvals{AuthzURL: authz.URL, APIID: "api_1"}
		t.Setenv(pontive.EnvSecretKey, "")
	}
	rs, err := resourceserver.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.rs = rs

	server := mcp.NewServer(&mcp.Implementation{Name: "acme-files", Version: "1.0.0"}, nil)
	handler := func(_ context.Context, req *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		f.mu.Lock()
		f.calls = append(f.calls, req.Params)
		f.mu.Unlock()
		text := "done for " + mcpsdk.PrincipalFrom(req).Sub
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
	}
	mcp.AddTool(server, &mcp.Tool{Name: "write_file", Description: "Write a file"}, handler)
	mcp.AddTool(server, &mcp.Tool{Name: "read_file", Description: "Read a file"}, handler)
	// deploy has the client confirm twice by input-required rounds of its
	// own, its step in requestState.
	mcp.AddTool(server, &mcp.Tool{Name: "deploy", Description: "Deploy"}, func(_ context.Context, req *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		f.mu.Lock()
		f.calls = append(f.calls, req.Params)
		f.mu.Unlock()
		confirm := func(step string) *mcp.CallToolResult {
			return &mcp.CallToolResult{RequestState: step, InputRequests: mcp.InputRequestMap{"confirm": &mcp.ElicitParams{
				Mode: "form", Message: "Deploy, " + step + "?", RequestedSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			}}}
		}
		switch req.Params.RequestState {
		case "":
			return confirm("step=1"), nil, nil
		case "step=1":
			return confirm("step=2"), nil, nil
		case "step=2":
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "deployed for " + mcpsdk.PrincipalFrom(req).Sub}}}, nil, nil
		}
		return nil, nil, fmt.Errorf("deploy: unknown state %q", req.Params.RequestState)
	})
	// The calendar tools need the user's Google token; they return the
	// fixture's interactions in turn.
	calendar := func(_ context.Context, req *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		if err := f.nextInteraction(req.Params); err != nil {
			return nil, nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "calendar for " + mcpsdk.PrincipalFrom(req).Sub}}}, nil, nil
	}
	mcp.AddTool(server, &mcp.Tool{Name: "read_calendar", Description: "Read the calendar"}, calendar)
	mcp.AddTool(server, &mcp.Tool{Name: "book_meeting", Description: "Book a meeting"}, calendar)
	server.AddTool(&mcp.Tool{Name: "raw_calendar", Description: "Read the calendar", InputSchema: map[string]any{"type": "object"}},
		func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			if err := f.nextInteraction(req.Params); err != nil {
				return nil, fmt.Errorf("raw_calendar: %w", err)
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "calendar"}}}, nil
		})
	server.AddReceivingMiddleware(mcpsdk.ToolScopes(rs))

	transport := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: version == ""})
	if chain == nil {
		chain = func(rs *resourceserver.ResourceServer, h http.Handler) http.Handler { return mcpsdk.Bearer(rs)(h) }
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", chain(rs, transport))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.url = srv.URL + "/mcp"
	return f
}

func handlerLayer(rs *resourceserver.ResourceServer, h http.Handler) http.Handler {
	scopes := rs.RequireToolScopes(resourceserver.ToolScopesOptions{Approvals: resourceserver.ToolApprovalsHandler})
	return rs.RequireBearer()(scopes(mcpsdk.Bearer(rs)(h)))
}

func (f *fixture) ran() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fixture) agentToken(scope string) string {
	return f.is.AccessToken(resource, testissuer.Claims{
		"scope": scope, "approval_scopes": []string{"files:write"}, "act": map[string]any{"sub": "agt_1"},
	})
}

type bearerTransport struct{ token string }

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

type client struct {
	session  *mcp.ClientSession
	mu       sync.Mutex
	elicited []*mcp.ElicitParams
}

// connect is an SDK client with the token, declaring URL-mode elicitation
// when answer is set ("accept", "decline", or "fail" for an error).
func (f *fixture) connect(t *testing.T, token, answer string) *client {
	t.Helper()
	c := &client{}
	opts := &mcp.ClientOptions{}
	if answer != "" {
		opts.Capabilities = &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}, URL: &mcp.URLElicitationCapabilities{}}}
		opts.ElicitationHandler = func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			c.mu.Lock()
			c.elicited = append(c.elicited, req.Params)
			c.mu.Unlock()
			if answer == "fail" {
				return nil, errors.New("the user closed the window")
			}
			return &mcp.ElicitResult{Action: answer}, nil
		}
	}
	transport := &mcp.StreamableClientTransport{Endpoint: f.url, HTTPClient: &http.Client{Transport: bearerTransport{token}}, MaxRetries: -1}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1.0.0"}, opts).
		Connect(context.Background(), transport, &mcp.ClientSessionOptions{ProtocolVersion: f.version})
	if err != nil {
		t.Fatal(err)
	}
	if got := session.InitializeResult().ProtocolVersion; f.version != "" && got != f.version || f.version == "" && got < "2026-07-28" {
		t.Fatalf("protocol %s", got)
	}
	t.Cleanup(func() { _ = session.Close() })
	c.session = session
	return c
}

func (c *client) write(t *testing.T) (text string, isError bool) {
	t.Helper()
	return c.call(t, "write_file", map[string]any{"path": "src/app.ts", "content": "hi"})
}

func (c *client) call(t *testing.T, name string, args map[string]any) (text string, isError bool) {
	t.Helper()
	res, err := c.session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("content: %+v", res.Content)
	}
	return res.Content[0].(*mcp.TextContent).Text, res.IsError
}

func TestToolErrorWhenTheClientCannotElicit(t *testing.T) {
	for _, version := range []string{legacy, ""} {
		f := newFixture(t, version, true, handlerLayer)
		f.authz.answers = []map[string]any{required}
		text, isError := f.connect(t, f.agentToken("files:write"), "").write(t)
		if !isError || !strings.Contains(text, approvalURL) || f.ran() != 0 {
			t.Fatalf("%q: %v %q, ran %d", version, isError, text, f.ran())
		}
		ctx := f.authz.contexts()
		if len(ctx) != 1 || ctx[0]["tool"] != "write_file" || ctx[0]["approval"].(map[string]any)["summary"] != "Call Write a file" {
			t.Fatalf("%q: %v", version, ctx)
		}
	}
}

func TestElicitsThenRetriesOnce(t *testing.T) {
	// 2025-11-25 sends elicitation/create during the call; 2026-07-28 answers
	// input required, and the client's retry carries the answer.
	for _, version := range []string{legacy, ""} {
		f := newFixture(t, version, true, handlerLayer)
		f.authz.answers = []map[string]any{required}
		c := f.connect(t, f.agentToken("files:write"), "accept")
		text, isError := c.write(t)
		if isError || text != "done for user_alice" || f.ran() != 1 {
			t.Fatalf("%q: %v %q, ran %d", version, isError, text, f.ran())
		}
		if len(c.elicited) != 1 {
			t.Fatalf("%q: elicited %d", version, len(c.elicited))
		}
		e := c.elicited[0]
		if e.Mode != "url" || e.URL != approvalURL || e.ElicitationID != "apr_1" || !strings.Contains(e.Message, "write_file") {
			t.Fatalf("%q: %+v", version, e)
		}
		ctx := f.authz.contexts()
		if len(ctx) != 2 || ctx[0]["approval_request_id"] != nil || ctx[1]["approval_request_id"] != "apr_1" {
			t.Fatalf("%q: %v", version, ctx)
		}
		first, _ := json.Marshal(ctx[0]["approval"])
		second, _ := json.Marshal(ctx[1]["approval"])
		if string(first) != string(second) {
			t.Fatalf("%q: the retry checks another call: %s %s", version, first, second)
		}
		// The tool sees none of the approval's input response or state.
		f.mu.Lock()
		params := f.calls[0]
		f.mu.Unlock()
		if len(params.InputResponses) != 0 || params.RequestState != "" {
			t.Fatalf("%q: the tool saw %+v", version, params)
		}
	}
}

func TestStillPendingAfterTheRetry(t *testing.T) {
	for _, version := range []string{legacy, ""} {
		f := newFixture(t, version, true, handlerLayer)
		f.authz.answers = []map[string]any{required, required}
		c := f.connect(t, f.agentToken("files:write"), "accept")
		text, isError := c.write(t)
		if !isError || !strings.Contains(text, approvalURL) || f.ran() != 0 || len(c.elicited) != 1 || len(f.authz.contexts()) != 2 {
			t.Fatalf("%q: %v %q, ran %d, elicited %d, checks %d", version, isError, text, f.ran(), len(c.elicited), len(f.authz.contexts()))
		}
	}
}

func TestDeclinedOrFailedElicitation(t *testing.T) {
	for _, answer := range []string{"decline", "cancel", "fail"} {
		f := newFixture(t, legacy, true, handlerLayer)
		f.authz.answers = []map[string]any{required}
		c := f.connect(t, f.agentToken("files:write"), answer)
		text, isError := c.write(t)
		if !isError || !strings.Contains(text, approvalURL) || f.ran() != 0 || len(f.authz.contexts()) != 1 {
			t.Fatalf("%s: %v %q, ran %d, checks %d", answer, isError, text, f.ran(), len(f.authz.contexts()))
		}
	}
	// On 2026-07-28 the declined answer comes back on the retry, which checks
	// once more, pinned, and answers the tool error.
	f := newFixture(t, "", true, handlerLayer)
	f.authz.answers = []map[string]any{required, required}
	dc := f.connect(t, f.agentToken("files:write"), "decline")
	text, isError := dc.write(t)
	ctx := f.authz.contexts()
	if !isError || !strings.Contains(text, approvalURL) || f.ran() != 0 || len(ctx) != 2 || ctx[1]["approval_request_id"] != "apr_1" {
		t.Fatalf("declined: %v %q, ran %d, %v", isError, text, f.ran(), ctx)
	}
}

func TestDenialUnavailableAndScopeRefusals(t *testing.T) {
	f := newFixture(t, legacy, true, nil)
	f.authz.answers = []map[string]any{{"decision": false, "context": map[string]any{
		"reason": "approval_denied", "approval_request": map[string]any{"id": "apr_1", "status": "denied"},
	}}}
	c := f.connect(t, f.agentToken("files:write"), "accept")
	if text, isError := c.write(t); !isError || !strings.Contains(text, "denied") || len(c.elicited) != 0 {
		t.Fatalf("denied: %v %q", isError, text)
	}

	// Without RequireToolScopes before the transport, a missing scope is the tool error.
	reader := f.connect(t, f.agentToken("files:read"), "")
	if text, isError := reader.write(t); !isError || !strings.Contains(text, "files:write") || f.ran() != 0 {
		t.Fatalf("scope: %v %q", isError, text)
	}

	none := newFixture(t, legacy, false, nil)
	if text, isError := none.connect(t, none.agentToken("files:write"), "accept").write(t); !isError || !strings.Contains(text, "approval_unavailable") {
		t.Fatalf("unavailable: %v %q", isError, text)
	}
}

func TestPassedAtTheHTTPLayerIsNotAskedAgain(t *testing.T) {
	// RequireToolScopes in its default layer checks and lets the call through;
	// ToolScopes takes RequireBearer's principal and does not check again.
	f := newFixture(t, legacy, true, func(rs *resourceserver.ResourceServer, h http.Handler) http.Handler {
		return rs.RequireBearer()(rs.RequireToolScopes()(mcpsdk.Bearer(rs)(h)))
	})
	c := f.connect(t, f.agentToken("files:write"), "accept")
	if _, isError := c.write(t); isError || f.ran() != 1 || len(f.authz.contexts()) != 1 {
		t.Fatalf("%v, ran %d, checks %d", isError, f.ran(), len(f.authz.contexts()))
	}

	// Waiting for approval, it answers there: no elicitation.
	f.authz.answers = []map[string]any{required}
	if text, isError := c.write(t); !isError || !strings.Contains(text, approvalURL) || len(c.elicited) != 0 {
		t.Fatalf("%v %q", isError, text)
	}
}

func TestAnUngatedToolRunsUnchecked(t *testing.T) {
	f := newFixture(t, "", true, handlerLayer)
	c := f.connect(t, f.agentToken("files:read files:write"), "")
	res, err := c.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "read_file", Arguments: map[string]any{"path": "a"}})
	if err != nil || res.IsError || f.ran() != 1 || len(f.authz.contexts()) != 0 {
		t.Fatalf("%v %+v, checks %d", err, res, len(f.authz.contexts()))
	}
}

func TestWithoutAPrincipal(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil)
	f := newFixture(t, legacy, true, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "write_file"}, func(context.Context, *mcp.CallToolRequest, map[string]any) (*mcp.CallToolResult, any, error) {
		t.Fatal("the tool ran")
		return nil, nil, nil
	})
	server.AddReceivingMiddleware(mcpsdk.ToolScopes(f.rs))
	st, ct := mcp.NewInMemoryTransports()
	if _, err := server.Connect(context.Background(), st, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "write_file", Arguments: map[string]any{}})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "verified Pontive access token") {
		t.Fatalf("%v %+v", err, res)
	}
}

func httpLayer(rs *resourceserver.ResourceServer, h http.Handler) http.Handler {
	return rs.RequireBearer()(rs.RequireToolScopes()(mcpsdk.Bearer(rs)(h)))
}

// requiredAfter answers allowed once, then approval required: an approval
// spent on the first check is never there for a second.
func requiredAfter(first ...map[string]any) []map[string]any {
	answers := slices.Concat(first, []map[string]any{{"decision": true}})
	for range 10 {
		answers = append(answers, required)
	}
	return answers
}

func TestAToolsOwnRoundsSpendOneApproval(t *testing.T) {
	// deploy asks the client twice by its own rounds. On 2026-07-28 each is
	// a new request; its continuation lets it through, with no second check.
	for _, tc := range []struct {
		name, version string
		chain         func(*resourceserver.ResourceServer, http.Handler) http.Handler
		elicited      int
	}{
		{"in the server, 2026-07-28", "", handlerLayer, 3},
		{"in the server, 2025-11-25", legacy, handlerLayer, 3},
		{"before the transport, 2026-07-28", "", httpLayer, 2},
		{"before the transport, 2025-11-25", legacy, httpLayer, 2},
	} {
		f := newFixture(t, tc.version, true, tc.chain)
		f.authz.answers = requiredAfter(required)
		c := f.connect(t, f.agentToken("files:write"), "accept")
		if tc.elicited == 2 {
			// No elicitation there: the agent calls again once approved.
			if text, isError := c.call(t, "deploy", map[string]any{"env": "prod"}); !isError || !strings.Contains(text, approvalURL) {
				t.Fatalf("%s: %v %q", tc.name, isError, text)
			}
		}
		text, isError := c.call(t, "deploy", map[string]any{"env": "prod"})
		if isError || text != "deployed for user_alice" || len(f.authz.contexts()) != 2 || len(c.elicited) != tc.elicited {
			t.Fatalf("%s: %v %q, checks %d, elicited %d", tc.name, isError, text, len(f.authz.contexts()), len(c.elicited))
		}
		// The tool ran three rounds with its own state and answers, never
		// the approval's.
		f.mu.Lock()
		calls := f.calls
		f.mu.Unlock()
		if len(calls) != 3 {
			t.Fatalf("%s: ran %d", tc.name, len(calls))
		}
		for i, want := range []string{"", "step=1", "step=2"} {
			_, confirmed := calls[i].InputResponses["confirm"]
			if calls[i].RequestState != want || confirmed != (i > 0) || len(calls[i].InputResponses) != min(i, 1) {
				t.Fatalf("%s: round %d: %+v", tc.name, i, calls[i])
			}
		}
	}
}

func TestAContinuationForAnotherCallIsGated(t *testing.T) {
	f := newFixture(t, "", true, handlerLayer)
	f.authz.answers = requiredAfter()
	ctx := context.Background()
	// Clients that drive the rounds themselves, with no elicitation: a gated
	// call is the tool error naming the approval URL.
	raw := func(token string) *mcp.ClientSession {
		transport := &mcp.StreamableClientTransport{Endpoint: f.url, HTTPClient: &http.Client{Transport: bearerTransport{token}}, MaxRetries: -1}
		s, err := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1.0.0"}, &mcp.ClientOptions{MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true}}).
			Connect(ctx, transport, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	agent := raw(f.agentToken("files:write"))
	call := func(s *mcp.ClientSession, name, env, state string) *mcp.CallToolResult {
		t.Helper()
		params := &mcp.CallToolParams{Name: name, Arguments: map[string]any{"env": env}, RequestState: state}
		if state != "" {
			params.InputResponses = mcp.InputResponseMap{"confirm": &mcp.ElicitResult{Action: "accept"}}
		}
		res, err := s.CallTool(ctx, params)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// Allowed, the approval spent: deploy asks to confirm, its state sealed.
	first := call(agent, "deploy", "prod", "")
	if !first.NeedsInput() || !strings.HasPrefix(first.RequestState, "pontive_call.") || resourceserver.ToolCallState(first.RequestState) != "step=1" || len(f.authz.contexts()) != 1 {
		t.Fatalf("first: %+v, checks %d", first, len(f.authz.contexts()))
	}

	gated := func(why string, res *mcp.CallToolResult, checks int) {
		t.Helper()
		if !res.IsError || len(res.Content) != 1 || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, approvalURL) || f.ran() != 1 || len(f.authz.contexts()) != checks {
			t.Fatalf("%s: %+v, ran %d, checks %d", why, res, f.ran(), len(f.authz.contexts()))
		}
	}
	gated("other arguments", call(agent, "deploy", "dev", first.RequestState), 2)
	gated("another tool", call(agent, "write_file", "prod", first.RequestState), 3)
	bob := raw(f.is.AccessToken(resource, testissuer.Claims{"sub": "user_bob", "scope": "files:write", "approval_scopes": []string{"files:write"}, "act": map[string]any{"sub": "agt_1"}}))
	gated("another principal", call(bob, "deploy", "prod", first.RequestState), 4)
	gated("its state altered", call(agent, "deploy", "prod", strings.TrimSuffix(first.RequestState, "step=1")+"step=2"), 5)
	gated("forged", call(agent, "deploy", "prod", "pontive_call.4102444800.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.step=1"), 6)

	// The same call's next round goes through unchecked, once.
	next := call(agent, "deploy", "prod", first.RequestState)
	if !next.NeedsInput() || resourceserver.ToolCallState(next.RequestState) != "step=2" || f.ran() != 2 || len(f.authz.contexts()) != 6 {
		t.Fatalf("next: %+v, ran %d, checks %d", next, f.ran(), len(f.authz.contexts()))
	}
	f.mu.Lock()
	seen := f.calls[1].RequestState
	f.mu.Unlock()
	if seen != "step=1" {
		t.Fatalf("the tool saw %q", seen)
	}
	replayed := call(agent, "deploy", "prod", first.RequestState)
	if !replayed.IsError || f.ran() != 2 || len(f.authz.contexts()) != 7 {
		t.Fatalf("replayed: %+v, ran %d, checks %d", replayed, f.ran(), len(f.authz.contexts()))
	}
}
