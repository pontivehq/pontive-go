package resourceserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/testissuer"
)

func gatedClaims(extra testissuer.Claims) testissuer.Claims {
	c := testissuer.Claims{"scope": "files:read files:write", "approval_scopes": []string{"files:write"}, "act": map[string]any{"sub": "agt_1"}}
	for k, v := range extra {
		c[k] = v
	}
	return c
}

// fakeClock is a settable clock for a Config.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestContinuationLetsOneRoundThrough(t *testing.T) {
	is := testissuer.New(t)
	h := newApprovalHost(t)
	clock := &fakeClock{t: time.Now()}
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes; c.now = clock.now }, withApprovals(h))
	ctx := context.Background()
	p := mustVerify(t, rs, is.AccessToken(resource, gatedClaims(nil)))
	args := json.RawMessage(`{"path":"src/app.ts","content":"hi"}`)

	if err := rs.AuthorizeTool(ctx, p, "write_file", args); err != nil || h.calls() != 1 {
		t.Fatalf("first round: %v, %d checks", err, h.calls())
	}
	state, err := rs.ContinueToolCall(ctx, p, "write_file", args, "step=1.a")
	if err != nil || !strings.HasPrefix(state, continuationPrefix) || ToolCallState(state) != "step=1.a" {
		t.Fatalf("%q %v", state, err)
	}

	// Every later check would need another approval.
	for range 20 {
		h.answers = append(h.answers, approvalAnswer("approval_required"))
	}
	gated := func(why string, p *Principal, name string, args json.RawMessage, state string) {
		t.Helper()
		before := h.calls()
		if err := rs.AuthorizeTool(ctx, p, name, args, ToolCallOptions{RequestState: state}); !errors.Is(err, approval.ErrRequired) || h.calls() != before+1 {
			t.Fatalf("%s: %v, %d checks", why, err, h.calls()-before)
		}
	}

	// For another call, it is checked as a new one.
	gated("other arguments", p, "write_file", json.RawMessage(`{"path":"src/app.ts","content":"bye"}`), state)
	gated("another tool", p, "read_file", args, state)
	gated("another principal", mustVerify(t, rs, is.AccessToken(resource, gatedClaims(testissuer.Claims{"sub": "user_bob"}))), "write_file", args, state)
	gated("another agent", mustVerify(t, rs, is.AccessToken(resource, gatedClaims(testissuer.Claims{"act": map[string]any{"sub": "agt_2"}}))), "write_file", args, state)
	gated("another organization", mustVerify(t, rs, is.AccessToken(resource, gatedClaims(testissuer.Claims{"org_id": "org_2"}))), "write_file", args, state)
	gated("the tool's state altered", p, "write_file", args, strings.TrimSuffix(state, "step=1.a")+"step=2")
	gated("the expiry altered", p, "write_file", args, continuationPrefix+"9"+strings.TrimPrefix(state, continuationPrefix))
	gated("no continuation", p, "write_file", args, "step=1.a")

	// The same call goes through unchecked once; the replay is checked.
	before := h.calls()
	if err := rs.AuthorizeTool(ctx, p, "write_file", json.RawMessage(`{ "content":"hi", "path":"src/app.ts" }`), ToolCallOptions{RequestState: state}); err != nil || h.calls() != before {
		t.Fatalf("continued: %v, %d checks", err, h.calls()-before)
	}
	gated("replayed", p, "write_file", args, state)

	// A refreshed token for the same principal continues; an expired continuation does not.
	next, _ := rs.ContinueToolCall(ctx, p, "write_file", args, "")
	refreshed := mustVerify(t, rs, is.AccessToken(resource, gatedClaims(testissuer.Claims{"jti": "refreshed"})))
	if err := rs.AuthorizeTool(ctx, refreshed, "write_file", args, ToolCallOptions{RequestState: next}); err != nil || h.calls() != before+1 {
		t.Fatalf("refreshed: %v", err)
	}
	late, _ := rs.ContinueToolCall(ctx, p, "write_file", args, "")
	clock.add(ContinuationTTL)
	gated("expired", p, "write_file", args, late)

	// A scope the principal's next token no longer holds is still refused.
	reader := mustVerify(t, rs, is.AccessToken(resource, gatedClaims(testissuer.Claims{"scope": "files:read"})))
	again, _ := rs.ContinueToolCall(ctx, p, "write_file", args, "")
	if err := rs.AuthorizeTool(ctx, reader, "write_file", args, ToolCallOptions{RequestState: again}); !errors.Is(err, ErrInsufficientScope) {
		t.Fatalf("scope: %v", err)
	}
}

func TestContinuationOnlyForGatedCalls(t *testing.T) {
	is := testissuer.New(t)
	h := newApprovalHost(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h))
	ctx := context.Background()
	p := mustVerify(t, rs, is.AccessToken(resource, gatedClaims(nil)))

	// list_files is reached through files:read alone, which is not gated: the
	// tool's state goes as it is, and the next round is checked as any is.
	if state, err := rs.ContinueToolCall(ctx, p, "list_files", json.RawMessage(`{}`), "step=1"); err != nil || state != "step=1" {
		t.Fatalf("%q %v", state, err)
	}
	if ToolCallState("step=1") != "step=1" || ToolCallState("pontive_call.1.x.y.z") != "pontive_call.1.x.y.z" {
		t.Fatal("ToolCallState of no continuation")
	}
	if _, err := rs.ContinueToolCall(ctx, p, "write_file", json.RawMessage(`{"a":1,"a":2}`), ""); err == nil {
		t.Fatal("arguments that cannot be digested")
	}
}

// failingStore fails every use.
type failingStore struct{}

func (failingStore) Use(context.Context, string, time.Time) (bool, error) {
	return false, errors.New("store down")
}

func TestContinuationAcrossReplicas(t *testing.T) {
	is := testissuer.New(t)
	h := newApprovalHost(t)
	ctx := context.Background()
	args := json.RawMessage(`{}`)
	store := &memoryContinuations{now: time.Now}
	shared := func(a *Approvals) { a.Continuations = store }
	one, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h, shared))
	two, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h, shared))
	p := mustVerify(t, one, is.AccessToken(resource, gatedClaims(nil)))

	// Replicas with the same secret key open each other's continuations, and
	// a shared store spends each once among them.
	state, _ := one.ContinueToolCall(ctx, p, "write_file", args, "")
	if err := two.AuthorizeTool(ctx, p, "write_file", args, ToolCallOptions{RequestState: state}); err != nil || h.calls() != 0 {
		t.Fatalf("another replica: %v, %d checks", err, h.calls())
	}
	if err := one.AuthorizeTool(ctx, p, "write_file", args, ToolCallOptions{RequestState: state}); err != nil || h.calls() != 1 {
		t.Fatalf("replayed to the first: %v, %d checks", err, h.calls())
	}

	// Client credentials share a key too; a token function cannot, and says so.
	cc := func(a *Approvals) { a.Credential = pontive.ClientCredentials{ClientID: "sa_1", ClientSecret: "s3cret"} }
	ccOne, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h, cc))
	ccTwo, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h, cc))
	state, _ = ccOne.ContinueToolCall(ctx, p, "write_file", args, "")
	if !ccTwo.continues(ctx, p, "write_file", args, state) {
		t.Fatal("client credentials: another replica refused it")
	}
	tf := func(a *Approvals) {
		a.Credential = pontive.TokenFunc(func(context.Context) (string, error) { return "t", nil })
	}
	tfOne, logs := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h, tf))
	tfTwo, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h, tf))
	state, _ = tfOne.ContinueToolCall(ctx, p, "write_file", args, "")
	if tfTwo.continues(ctx, p, "write_file", args, state) || !strings.Contains(logs.String(), "this process alone") {
		t.Fatalf("token function: %s", logs)
	}
	if !tfOne.continues(ctx, p, "write_file", args, state) {
		t.Fatal("token function: the sealing process refused it")
	}

	// Another API sharing the secret key does not accept it.
	other, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes; c.Resource = "https://other.acme.test/mcp" }, withApprovals(h))
	state, _ = one.ContinueToolCall(ctx, p, "write_file", args, "")
	if other.continues(ctx, p, "write_file", args, state) {
		t.Fatal("another API accepted it")
	}

	// A store that fails: checked again, and logged.
	failing, logs := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h, func(a *Approvals) { a.Continuations = failingStore{} }))
	state, _ = failing.ContinueToolCall(ctx, p, "write_file", args, "")
	if failing.continues(ctx, p, "write_file", args, state) || !strings.Contains(logs.String(), "store down") {
		t.Fatalf("failing store: %s", logs)
	}
}

func TestContinuationAtTheHTTPLayer(t *testing.T) {
	is := testissuer.New(t)
	h := newApprovalHost(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h))
	ctx := context.Background()
	p := mustVerify(t, rs, is.AccessToken(resource, gatedClaims(nil)))
	state, _ := rs.ContinueToolCall(ctx, p, "write_file", json.RawMessage(`{"path":"a"}`), "step=1")
	round := func(id int, state any) []byte {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{
			"name": "write_file", "arguments": map[string]any{"path": "a"}, "requestState": state,
		}})
		return b
	}

	// The round is let through unchecked, and the handler gate does not use
	// the continuation again.
	if err := rs.AuthorizeToolCalls(ctx, p, round(2, state)); err != nil || h.calls() != 0 {
		t.Fatalf("http layer: %v, %d checks", err, h.calls())
	}
	if err := rs.AuthorizeTool(ctx, p, "write_file", json.RawMessage(`{"path":"a"}`), ToolCallOptions{CallID: json.RawMessage("2"), RequestState: state}); err != nil || h.calls() != 0 {
		t.Fatalf("handler gate: %v, %d checks", err, h.calls())
	}

	// Replayed, or not a string: checked.
	h.answers = []map[string]any{approvalAnswer("approval_required"), approvalAnswer("approval_required")}
	if err := rs.AuthorizeToolCalls(ctx, p, round(3, state)); !errors.Is(err, approval.ErrRequired) || h.calls() != 1 {
		t.Fatalf("replayed: %v, %d checks", err, h.calls())
	}
	if err := rs.AuthorizeToolCalls(ctx, p, round(4, map[string]any{"s": state})); !errors.Is(err, approval.ErrRequired) || h.calls() != 2 {
		t.Fatalf("not a string: %v, %d checks", err, h.calls())
	}
}
