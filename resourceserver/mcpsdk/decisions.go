package mcpsdk

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/decisions"
)

// ToolDecision is how a paid tool's calls are decided (pontive-spec 56):
// set Consume for a call whose price is known before it runs, or Hold for
// one priced after it runs, from the call. The request's TransactionID may
// be left empty: it is then the session's id and the call's JSON-RPC id,
// which a stateless server has none of, so there the builder sets one,
// such as an idempotency key among the arguments. Its Approval may be left
// nil: an approver then sees "Call {tool}", bound to the arguments.
type ToolDecision struct {
	Consume func(call *mcp.CallToolRequest) (decisions.ConsumeRequest, error)
	Hold    func(call *mcp.CallToolRequest) (decisions.HoldRequest, error)
}

// ToolDecisions is receiving middleware for an mcp.Server that decides each
// tools/call of a tool in tools with the decisions client before the tool
// runs, for the principal TokenVerifier verified. The tool runs only when
// the decision allowed it, with the decision in its context
// (decisions.DecisionFrom), or the hold (decisions.HoldFrom), which the
// tool settles with what the call used. A refusal is the call's tool error
// result naming the reason, and the approval page when a person must
// approve; the client's next call goes ahead once approved.
//
// A hold the tool left open when it returns is released when the call
// failed (an error, a tool error result or a panic) and settled at its held
// lines otherwise; one whose tool answers input required (MCP 2026-07-28)
// stays open, and the next round, with the same transaction id, decides
// again and replays it. Tools not in the map pass through.
//
// Mount it after ToolScopes, which holds every call to its scopes first:
//
//	server.AddReceivingMiddleware(mcpsdk.ToolScopes(rs), mcpsdk.ToolDecisions(d, map[string]mcpsdk.ToolDecision{
//		"summarize": {Hold: func(call *mcp.CallToolRequest) (decisions.HoldRequest, error) {
//			return decisions.HoldRequest{
//				Permission: "document_read", Resource: decisions.Resource{Type: "document", ID: docID(call)},
//				Lines: []decisions.Line{{Feature: "ai_credits", Quantity: "50"}},
//			}, nil
//		}},
//	}))
//
// ToolScopes' approval gate is the tool's, and the decision's is the
// permission's: a tool whose approval the decision asks for needs no
// approval rule of its own besides.
func ToolDecisions(d *decisions.Client, tools map[string]ToolDecision) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			call, ok := req.(*mcp.CallToolRequest)
			if method != "tools/call" || !ok || call.Params == nil {
				return next(ctx, method, req)
			}
			td, ok := tools[call.Params.Name]
			if !ok || (td.Consume == nil && td.Hold == nil) {
				return next(ctx, method, req)
			}
			run := func(ctx context.Context) (mcp.Result, error) { return next(ctx, method, req) }
			if td.Hold != nil {
				return decideHold(ctx, d, call, td.Hold, run)
			}
			return decideConsume(ctx, d, call, td.Consume, run)
		}
	}
}

func decideConsume(ctx context.Context, d *decisions.Client, call *mcp.CallToolRequest, build func(*mcp.CallToolRequest) (decisions.ConsumeRequest, error), run func(context.Context) (mcp.Result, error)) (mcp.Result, error) {
	p := PrincipalFrom(call)
	if p == nil {
		return unverified(call.Params.Name), nil
	}
	req, err := build(call)
	if err != nil {
		return undecided(call.Params.Name, err), nil
	}
	if req.TransactionID, err = transactionID(call, req.TransactionID); err != nil {
		return undecided(call.Params.Name, err), nil
	}
	req.Approval = approvalOf(call, req.Approval)
	dec, err := d.RequireAndConsume(ctx, p, req)
	if err != nil {
		return refusedDecision(ctx, call.Params.Name, err)
	}
	return run(decisions.WithDecision(ctx, dec))
}

func decideHold(ctx context.Context, d *decisions.Client, call *mcp.CallToolRequest, build func(*mcp.CallToolRequest) (decisions.HoldRequest, error), run func(context.Context) (mcp.Result, error)) (res mcp.Result, err error) {
	p := PrincipalFrom(call)
	if p == nil {
		return unverified(call.Params.Name), nil
	}
	req, err := build(call)
	if err != nil {
		return undecided(call.Params.Name, err), nil
	}
	if req.TransactionID, err = transactionID(call, req.TransactionID); err != nil {
		return undecided(call.Params.Name, err), nil
	}
	req.Approval = approvalOf(call, req.Approval)
	h, err := d.RequireAndHold(ctx, p, req)
	if err != nil {
		return refusedDecision(ctx, call.Params.Name, err)
	}
	defer func() {
		if v := recover(); v != nil {
			finishHold(ctx, h, true)
			panic(v)
		}
		r, _ := res.(*mcp.CallToolResult)
		if err == nil && r != nil && r.InputRequests != nil {
			return // another round follows, which replays the hold
		}
		finishHold(ctx, h, err != nil || r == nil || r.IsError)
	}()
	return run(decisions.WithHold(ctx, h))
}

// finishHold closes a hold its tool left open: released when the call
// failed, settled at its held lines otherwise.
func finishHold(ctx context.Context, h *decisions.Hold, failed bool) {
	if h.Closed() {
		return
	}
	var err error
	if failed {
		err = h.Release()
	} else {
		slog.WarnContext(ctx, "pontive: the tool reported no usage; its hold is settled at its held lines", "hold_id", h.ID, "transaction_id", h.TransactionID)
		err = h.SettleHeld()
	}
	if err != nil {
		slog.ErrorContext(ctx, "pontive: a tool's hold could not be closed", "hold_id", h.ID, "transaction_id", h.TransactionID, "error", err)
	}
}

// transactionID is the builder's, or the session's id and the call's
// JSON-RPC id, the same on a transport's retry of the call.
func transactionID(call *mcp.CallToolRequest, given string) (string, error) {
	if given != "" {
		return given, nil
	}
	var session string
	if call.Session != nil {
		session = call.Session.ID()
	}
	if session == "" || !call.ID.IsValid() {
		return "", fmt.Errorf("a stateless server has no session id to make the call's transaction id of, so the tool's decision must set TransactionID")
	}
	return fmt.Sprintf("%s:%v", session, call.ID.Raw()), nil
}

// approvalOf is the builder's approval, or "Call {tool}" bound to the
// call's arguments.
func approvalOf(call *mcp.CallToolRequest, given *decisions.Approval) *decisions.Approval {
	if given != nil {
		return given
	}
	args := call.Params.Arguments
	if len(args) == 0 || string(args) == "null" {
		args = json.RawMessage("{}")
	}
	a := &decisions.Approval{Summary: "Call " + call.Params.Name}
	if digest, err := approval.DigestJSON(args); err == nil {
		a.DetailsDigest = digest
	}
	return a
}

// refusedDecision is a refused decision's tool error result; an error no
// refusal explains, such as a canceled context, is returned.
func refusedDecision(ctx context.Context, tool string, err error) (mcp.Result, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return toolError(decisions.ToolResultText(tool, err)), nil
}

func unverified(name string) *mcp.CallToolResult {
	return toolError(fmt.Sprintf("The tool %q was not run: it needs a verified Pontive access token, which this server did not get.", name))
}

func undecided(name string, err error) *mcp.CallToolResult {
	return toolError(fmt.Sprintf("The tool %q was not run: it could not be decided: %v.", name, err))
}
