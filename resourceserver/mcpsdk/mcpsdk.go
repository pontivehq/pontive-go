// Package mcpsdk connects a [resourceserver.ResourceServer] to the official
// MCP Go SDK (github.com/modelcontextprotocol/go-sdk), the one package of
// this module that imports it:
//
//   - [Bearer] and [TokenVerifier]: the SDK's bearer middleware over the
//     resource server, whose TokenInfo carries the verified principal
//     ([PrincipalFrom] reads it in a tool).
//   - [ToolScopes]: receiving middleware that holds every tools/call to the
//     scopes listing the tool (pontive-spec 44 §12) and to its approval gate
//     (pontive-spec 51 §7.2, §10.2), inside the server, where it can ask the
//     client to open the approval page by URL-mode elicitation, and the
//     /connect page a tool's provider token needs the user to act on.
//   - [ToolDecisions]: receiving middleware that decides each call of a paid
//     tool, its consume or its hold, with the transactions package before the
//     tool runs (pontive-spec 56), from a per-tool map, asking for a
//     decision's approval by URL-mode elicitation as ToolScopes does.
//
// While a person must approve a call, a client that declared URL-mode
// elicitation is asked to open the approval page, and once it answers the
// check is made once more, pinned to the approval request: the tool runs if
// the person approved by then. A client on MCP 2025-11-25 or earlier is sent
// elicitation/create during the call; one on 2026-07-28 gets an
// input-required result carrying the elicitation, and its retry carries the
// answer. Otherwise, or when the retry still waits, the call's result is a
// tool error naming the approval URL, and the client's next call goes ahead
// once approved. A denial, an expiry and an approval that cannot be asked for
// are tool errors too.
//
// A tool that needs a user's provider token (package providertoken,
// pontive-spec 62 §9) may return the *providertoken.InteractionRequiredError
// its Get returned, as its error or wrapped: the user must connect the
// account, connect it again, grant a scope, or have the release approved.
// ToolScopes asks a client that declared URL-mode elicitation to open the
// error's link, the hosted /connect or /approve page, the same way, and once
// it accepts runs the tool once more; the tool never sees the elicitation's
// answer or state. Otherwise, when the client would not open the link, or
// when the tool needs the user again, the call's result is the tool error
// InteractionRequiredError.ToolResultText words, naming the link. On a gated
// tool the run after the user acted is not checked again.
//
// A call is gated once, however many rounds its tool takes. On 2026-07-28 a
// tool that asks the client for input answers input required, and each
// round after is a new request; once the gate let the call through, the
// tool's requestState is sealed in a continuation (see
// [resourceserver.ResourceServer.ContinueToolCall]) that lets the next round,
// for the same principal, tool and arguments, through without another check,
// so a one-call approval is spent once. The tool gets its own state back. A
// continuation is good for five minutes and one round; a stale, replayed or
// altered one, or one for another call, is checked as a new call. On earlier
// revisions the SDK asks the client during the call, which is gated once
// already.
//
//	server := mcp.NewServer(&mcp.Implementation{Name: "acme-files", Version: "1.0.0"}, nil)
//	server.AddReceivingMiddleware(mcpsdk.ToolScopes(rs))
//	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
//	scopes := rs.RequireToolScopes(resourceserver.ToolScopesOptions{Approvals: resourceserver.ToolApprovalsHandler})
//	mux.Handle("/mcp", rs.RequireBearer()(scopes(mcpsdk.Bearer(rs)(handler))))
package mcpsdk

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/providertoken"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// PrincipalKey is the key of the verified *resourceserver.Principal in the
// SDK's TokenInfo.Extra. A verifier of your own puts it there for ToolScopes.
const PrincipalKey = "principal"

// The input request a 2026-07-28 client is asked to fulfill, and the state
// its retry echoes: the approval request's id.
const (
	inputKey    = "pontive_approval"
	statePrefix = "pontive_approval:"
)

// The input request a 2026-07-28 client is asked to fulfill when a tool
// needs the user to act on a provider token (pontive-spec 62 §9), and the
// state its retry echoes: the interaction and the tool's own state.
const (
	interactionKey         = "pontive_interaction"
	interactionStatePrefix = "pontive_interaction:"
)

// protocolMRTR is the MCP revision from which a server asks for input with
// an input-required result instead of a request of its own (SEP-2322).
const protocolMRTR = "2026-07-28"

// TokenVerifier is the SDK's token verifier over the resource server: a
// valid Pontive access token becomes TokenInfo with the principal under
// PrincipalKey; any other is auth.ErrInvalidToken, which the SDK answers 401.
// Behind RequireBearer it takes the principal RequireBearer verified for the
// same token, so a call RequireToolScopes let through is not asked about
// again.
func TokenVerifier(rs *resourceserver.ResourceServer) auth.TokenVerifier {
	return func(ctx context.Context, token string, r *http.Request) (*auth.TokenInfo, error) {
		var p *resourceserver.Principal
		if r != nil {
			if q := resourceserver.PrincipalFrom(r.Context()); q != nil && q.Token == token {
				p = q
			}
		}
		if p == nil {
			var err error
			p, err = rs.VerifyToken(ctx, token)
			if errors.Is(err, resourceserver.ErrInvalidToken) {
				return nil, fmt.Errorf("%w: %w", auth.ErrInvalidToken, err)
			}
			if err != nil {
				return nil, err
			}
		}
		return &auth.TokenInfo{Scopes: p.Scopes, Expiration: p.ExpiresAt, UserID: p.Sub, Extra: map[string]any{PrincipalKey: p}}, nil
	}
}

// Bearer is the SDK's bearer middleware with TokenVerifier, naming the
// resource server's metadata in its challenge and allowing its leeway.
func Bearer(rs *resourceserver.ResourceServer) func(http.Handler) http.Handler {
	return auth.RequireBearerToken(TokenVerifier(rs), &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: rs.MetadataURL(),
		ClockSkew:           rs.Leeway(),
	})
}

// PrincipalFrom is the principal TokenVerifier put in a request's TokenInfo,
// or nil.
func PrincipalFrom(req mcp.Request) *resourceserver.Principal {
	if req == nil {
		return nil
	}
	extra := req.GetExtra()
	if extra == nil || extra.TokenInfo == nil {
		return nil
	}
	p, _ := extra.TokenInfo.Extra[PrincipalKey].(*resourceserver.Principal)
	return p
}

// ToolScopes is receiving middleware for an mcp.Server that holds every
// tools/call to the scopes listing the tool and to its approval gate, as
// ResourceServer.AuthorizeTool decides them with the call's arguments. A
// refusal is the call's tool error result, never a JSON-RPC error; for the
// 403 an MCP client steps up from, mount RequireToolScopes before the
// transport too. Mount Bearer (or a verifier that sets PrincipalKey) on the
// transport:
//
//	server.AddReceivingMiddleware(mcpsdk.ToolScopes(rs))
//
// With RequireToolScopes in its default ToolApprovalsHTTP layer the gate ran
// there already: a call it let through is not asked about again, and one
// waiting for approval was answered there, with no elicitation. Use
// ToolApprovalsHandler to have the approval page sent by elicitation.
//
// When a tool the gate let through answers input required (MCP 2026-07-28),
// its requestState carries the call's continuation, and the next round,
// checked in either layer, is let through without spending an approval
// again; the tool sees its own requestState. Do not use the input request
// keys "pontive_approval" and "pontive_interaction" in a tool.
//
// A tool that returns a *providertoken.InteractionRequiredError, as its
// error or wrapped, has its link elicited and runs once more after the
// client accepts; otherwise the call's result is its ToolResultText.
func ToolScopes(rs *resourceserver.ResourceServer) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			call, ok := req.(*mcp.CallToolRequest)
			if method != "tools/call" || !ok || call.Params == nil {
				return next(ctx, method, req)
			}
			return gate(ctx, rs, call, func(r *mcp.CallToolRequest) (mcp.Result, error) {
				return interact(ctx, r, func(r *mcp.CallToolRequest) (mcp.Result, error) { return next(ctx, method, r) })
			})
		}
	}
}

func gate(ctx context.Context, rs *resourceserver.ResourceServer, call *mcp.CallToolRequest, run func(*mcp.CallToolRequest) (mcp.Result, error)) (mcp.Result, error) {
	name := call.Params.Name
	p := PrincipalFrom(call)
	if p == nil {
		return toolError(fmt.Sprintf("The tool %s needs a verified Pontive access token, which this server did not get.", name)), nil
	}
	args := call.Params.Arguments
	if len(args) == 0 || string(args) == "null" {
		args = json.RawMessage("{}")
	}

	// A 2026-07-28 client's retry, carrying its answer to the elicitation:
	// the check once more, pinned to the request, and no second elicitation.
	if answered, requestID, stripped := approvalAnswer(call); answered {
		err := rs.AuthorizeTool(ctx, p, name, args, resourceserver.ToolCallOptions{RequestID: requestID})
		if err != nil {
			return refusal(err)
		}
		return runRound(ctx, rs, p, name, args, withState(stripped, resourceserver.ToolCallState(stripped.Params.RequestState)), run)
	}

	// A later round of a call the gate let through echoes its continuation,
	// which lets it through once; the tool gets its own state back.
	opts := resourceserver.ToolCallOptions{RequestState: call.Params.RequestState}
	if call.ID.IsValid() {
		if id, err := json.Marshal(call.ID.Raw()); err == nil {
			opts.CallID = id
		}
	}
	err := rs.AuthorizeTool(ctx, p, name, args, opts)
	if err == nil {
		return runRound(ctx, rs, p, name, args, withState(call, resourceserver.ToolCallState(call.Params.RequestState)), run)
	}
	var ae *approval.RequiredError
	if !errors.As(err, &ae) || ae.Reason != approval.ReasonRequired || ae.URL() == "" || ae.RequestID() == "" || !elicitsURL(call) {
		return refusal(err)
	}

	params := &mcp.ElicitParams{
		Mode:          "url",
		Message:       fmt.Sprintf("The call to %s needs a person's approval. Open the page to approve or deny it.", name),
		URL:           ae.URL(),
		ElicitationID: ae.RequestID(),
	}
	if call.ProtocolVersion() >= protocolMRTR {
		return &mcp.CallToolResult{
			InputRequests: mcp.InputRequestMap{inputKey: params},
			RequestState:  statePrefix + ae.RequestID(),
		}, nil
	}
	answer, err := call.Session.Elicit(ctx, params)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || answer == nil || answer.Action != "accept" {
		// No back channel, the client failed, or the user would not open
		// the page: the tool error still names the URL.
		return refusal(ae)
	}
	if err := rs.AuthorizeTool(ctx, p, name, args, resourceserver.ToolCallOptions{RequestID: ae.RequestID()}); err != nil {
		return refusal(err)
	}
	return runRound(ctx, rs, p, name, args, call, run)
}

// runRound runs a call the gate let through. When the tool answers input
// required (2026-07-28: on earlier revisions the SDK asks the client during
// the call, and the tool's answer is final here), its requestState carries
// the call's continuation, so the client's next round is not gated again.
func runRound(ctx context.Context, rs *resourceserver.ResourceServer, p *resourceserver.Principal, name string, args json.RawMessage, call *mcp.CallToolRequest, run func(*mcp.CallToolRequest) (mcp.Result, error)) (mcp.Result, error) {
	res, err := run(call)
	r, ok := res.(*mcp.CallToolResult)
	if err != nil || !ok || r == nil || (r.InputRequests == nil && r.RequestState == "") {
		return res, err
	}
	state, err := rs.ContinueToolCall(ctx, p, name, args, r.RequestState)
	if err != nil {
		return nil, err
	}
	r.RequestState = state
	return r, nil
}

// withState is the call as the tool sees it, with its own requestState.
func withState(call *mcp.CallToolRequest, state string) *mcp.CallToolRequest {
	if state == call.Params.RequestState {
		return call
	}
	params := *call.Params
	params.RequestState = state
	return &mcp.CallToolRequest{Session: call.Session, Params: &params, Extra: call.Extra, ID: call.ID}
}

// elicitsURL reports whether the client declared URL-mode elicitation.
func elicitsURL(call *mcp.CallToolRequest) bool {
	caps := call.ClientCapabilities()
	return caps != nil && caps.Elicitation != nil && caps.Elicitation.URL != nil
}

// approvalAnswer finds the client's answer to the approval elicitation in a
// retried call, and the call as the tool sees it: without that answer and
// the state that came with it.
func approvalAnswer(call *mcp.CallToolRequest) (answered bool, requestID string, stripped *mcp.CallToolRequest) {
	if _, ok := call.Params.InputResponses[inputKey]; !ok {
		return false, "", call
	}
	params := *call.Params
	params.InputResponses = make(mcp.InputResponseMap, len(call.Params.InputResponses))
	for k, v := range call.Params.InputResponses {
		if k != inputKey {
			params.InputResponses[k] = v
		}
	}
	if len(params.InputResponses) == 0 {
		params.InputResponses = nil
	}
	if id, ok := strings.CutPrefix(params.RequestState, statePrefix); ok {
		requestID = id
		params.RequestState = ""
	}
	return true, requestID, &mcp.CallToolRequest{Session: call.Session, Params: &params, Extra: call.Extra, ID: call.ID}
}

// refusal is a refused call's tool error result; an error that is no
// refusal (a canceled context, the tool map out of reach) is returned.
func refusal(err error) (mcp.Result, error) {
	var ae *approval.RequiredError
	if errors.As(err, &ae) {
		return toolError(ae.ToolResultText()), nil
	}
	var be *resourceserver.BearerError
	if errors.As(err, &be) {
		return toolError(be.Description), nil
	}
	return nil, err
}

func toolError(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}, IsError: true}
}

// interact runs a call the gate let through, and when the tool returns a
// *providertoken.InteractionRequiredError (pontive-spec 62 §9) asks a client
// that declared URL-mode elicitation to open its link, then runs the tool
// once more. A client on MCP 2025-11-25 or earlier is sent
// elicitation/create during the call; one on 2026-07-28 gets an
// input-required result carrying it, and its retry carries the answer, which
// the tool never sees. Otherwise, when the client would not open the link,
// or when the tool needs the user again, the call's result is the tool error
// ToolResultText words, naming the link.
func interact(ctx context.Context, call *mcp.CallToolRequest, run func(*mcp.CallToolRequest) (mcp.Result, error)) (mcp.Result, error) {
	if answered, accepted, first, retry := interactionAnswer(call); answered {
		if !accepted {
			return toolError(first.ToolResultText()), nil
		}
		return runOnce(retry, run)
	}
	res, err := run(call)
	ie := interactionError(res, err)
	if ie == nil {
		return res, err
	}
	if ie.InteractionURI == "" || !elicitsURL(call) {
		return toolError(ie.ToolResultText()), nil
	}
	params := &mcp.ElicitParams{
		Mode:          "url",
		Message:       ie.ElicitationMessage(),
		URL:           ie.InteractionURI,
		ElicitationID: ie.ElicitationID(),
	}
	if call.ProtocolVersion() >= protocolMRTR {
		return &mcp.CallToolResult{InputRequests: mcp.InputRequestMap{interactionKey: params}, RequestState: interactionState(ie, call.Params.RequestState)}, nil
	}
	answer, err := call.Session.Elicit(ctx, params)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// No back channel, the client failed, or the user would not open the
	// link: the tool error still names it.
	if accepted := err == nil && answer != nil && answer.Action == "accept"; !accepted {
		return toolError(ie.ToolResultText()), nil
	}
	return runOnce(call, run)
}

// runOnce is the one retry after the user acted: an interaction the tool
// still needs is the tool error, never a second elicitation.
func runOnce(call *mcp.CallToolRequest, run func(*mcp.CallToolRequest) (mcp.Result, error)) (mcp.Result, error) {
	res, err := run(call)
	if ie := interactionError(res, err); ie != nil {
		return toolError(ie.ToolResultText()), nil
	}
	return res, err
}

// interactionError is the *providertoken.InteractionRequiredError a tool
// returned, as its error or as the error its result was set with
// (mcp.CallToolResult.SetError, which the SDK uses for a typed handler's
// error), or nil.
func interactionError(res mcp.Result, err error) *providertoken.InteractionRequiredError {
	var ie *providertoken.InteractionRequiredError
	if err != nil && errors.As(err, &ie) {
		return ie
	}
	if r, ok := res.(*mcp.CallToolResult); ok && r != nil {
		if e := r.GetError(); e != nil && errors.As(e, &ie) {
			return ie
		}
	}
	return nil
}

// sealedInteraction is the interaction a 2026-07-28 client's retry echoes in
// its requestState: enough to word the tool error if the user would not open
// the link, and the tool's own state of the round that needed it.
type sealedInteraction struct {
	Reason            string   `json:"r"`
	InteractionURI    string   `json:"u,omitempty"`
	MissingScopes     []string `json:"m,omitempty"`
	ApprovalRequestID string   `json:"a,omitempty"`
	AppID             string   `json:"p,omitempty"`
	Connection        string   `json:"c,omitempty"`
	State             string   `json:"s,omitempty"`
}

func interactionState(ie *providertoken.InteractionRequiredError, toolState string) string {
	// Strings only: it marshals.
	b, _ := json.Marshal(sealedInteraction{
		Reason: ie.Reason, InteractionURI: ie.InteractionURI, MissingScopes: ie.MissingScopes,
		ApprovalRequestID: ie.ApprovalRequestID, AppID: ie.AppID, Connection: ie.Connection, State: toolState,
	})
	return interactionStatePrefix + base64.RawURLEncoding.EncodeToString(b)
}

// interactionAnswer finds the client's answer to the interaction's
// elicitation in a retried call: whether it accepted, the interaction it
// answered, and the call as the tool sees it, without that answer and with
// its own state back.
func interactionAnswer(call *mcp.CallToolRequest) (answered, accepted bool, ie *providertoken.InteractionRequiredError, retry *mcp.CallToolRequest) {
	response, ok := call.Params.InputResponses[interactionKey]
	if !ok {
		return false, false, nil, call
	}
	if r, isResult := response.(*mcp.ElicitResult); isResult && r != nil {
		accepted = r.Action == "accept"
	}
	params := *call.Params
	params.InputResponses = make(mcp.InputResponseMap, len(call.Params.InputResponses))
	for k, v := range call.Params.InputResponses {
		if k != interactionKey {
			params.InputResponses[k] = v
		}
	}
	if len(params.InputResponses) == 0 {
		params.InputResponses = nil
	}
	var sealed sealedInteraction
	if raw, ok := strings.CutPrefix(params.RequestState, interactionStatePrefix); ok {
		if b, err := base64.RawURLEncoding.DecodeString(raw); err == nil {
			_ = json.Unmarshal(b, &sealed)
		}
		params.RequestState = sealed.State
	}
	ie = &providertoken.InteractionRequiredError{
		Reason: sealed.Reason, InteractionURI: sealed.InteractionURI, MissingScopes: sealed.MissingScopes,
		ApprovalRequestID: sealed.ApprovalRequestID, AppID: sealed.AppID, Connection: sealed.Connection,
	}
	return true, accepted, ie, &mcp.CallToolRequest{Session: call.Session, Params: &params, Extra: call.Extra, ID: call.ID}
}
