// Package resourceserver protects an API or an MCP server with the access
// tokens a Pontive instance issued for it (pontive-spec 44 §11).
//
// A [ResourceServer] verifies bearer tokens locally against each issuer's
// cached keys (RFC 9068 access tokens: typ at+jwt, iss, aud, exp, nbf, an
// asymmetric signature), answers a missing or failing token with the
// WWW-Authenticate challenge OAuth and MCP clients follow, and serves the
// API's protected resource metadata (RFC 9728). Per request it calls nothing
// but the cached keys, except for a call that needs a person's approval
// (below).
//
// Its middleware is plain net/http, func(http.Handler) http.Handler, so it
// works as it is with net/http, chi and echo (echo.WrapMiddleware):
//
//	rs, err := resourceserver.New(resourceserver.Config{
//		Issuers:  []string{"https://acme.auth.us.pontive.app"},
//		Resource: "https://api.acme.com",
//		Scopes:   resourceserver.ScopeKeys("files:read", "files:write"),
//	})
//	if err != nil {
//		log.Fatal(err)
//	}
//
//	mux := http.NewServeMux()
//	read := rs.RequireBearer(resourceserver.BearerOptions{Scopes: []string{"files:read"}})
//	mux.Handle("GET /files", read(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
//		p := resourceserver.PrincipalFrom(r.Context())
//		fmt.Fprintf(w, "hello %s", p.Sub)
//	})))
//	log.Fatal(http.ListenAndServe(":8080", rs.WellKnown(mux)))
//
// # Delegated principals
//
// A token an agent holds for a user carries act.sub agt_…: the [Principal] is
// delegated (IsDelegated), Sub is the user and Actor is the agent. Its
// authority is the intersection of both. Never read or write your own data by
// Sub alone for one; check by token with the authz package.
//
// A token issued to a third-party app, an MCP client admitted by its metadata
// document (CIMD) or one that registered itself (DCR), names the app in its
// third_party_client claim: [Principal].ThirdPartyClient, its app_… id and
// origin. A token a service account relayed carries the one the exchange
// copied from the subject token. The billing package attributes usage to it.
//
// # Approvals
//
// A customer can require a person's approval before an agent or a
// third-party client does something (pontive-spec 51). The token says which
// of its permissions and scopes that is for its caller: approval_permissions
// ([Principal].ApprovalPermissions, never in Permissions) and approval_scopes
// ([Principal].ApprovalScopes). A route requiring such a permission
// ([BearerOptions].Permissions, or [ResourceServer.HasPermission] in a
// handler) and a tools/call reaching a tool through such a scope
// ([ResourceServer.RequireToolScopes]) make one action check by token with
// Pontive: allowed when the person approved (the approval is spent), else an
// [*approval.RequiredError] carrying the approval URL. An HTTP route answers
// it 403 {"error": {"code": "approval_required", "approval_request_id",
// "approval_url", "retry_after"}}; a tools/call gets an MCP tool error result
// naming the URL. The caller retries once the person approved. In an MCP
// server on the official MCP Go SDK, the mcpsdk package gates the call inside
// the server instead ([ToolApprovalsHandler]), where it asks a client that
// declared URL-mode elicitation to open the approval page, then checks once
// more, pinned to the request ([ToolCallOptions].RequestID).
//
// A tool call is gated once, however many rounds it takes. On MCP 2026-07-28
// a tool that needs the client's input answers input required and the client
// calls again, a new request each round. [ResourceServer.ContinueToolCall]
// seals the tool's requestState in a continuation, an HMAC binding this API,
// the principal, the tool and the digest of its arguments, good for
// [ContinuationTTL] and one round; the next round echoes it
// ([ToolCallOptions].RequestState) and is let through with no second check,
// so a one-call approval is not spent twice. The key is derived from the
// approvals credential, so replicas sharing the secret key open each other's
// continuations; [Approvals].Continuations is where each is marked used,
// this process's memory unless you give a store the replicas share.
//
// The checks need a credential holding sys:authz:check ([Config].Approvals,
// or PONTIVE_SECRET_KEY), and a tool gate the API's id. Without them, or when
// the authz host refuses the credential, fails, answers something unreadable
// or cannot be reached, a gated call is refused approval_unavailable: a rule
// is never skipped. A token Pontive answers invalid_token for is a 401.
//
// # Errors
//
// Verify and VerifyToken return a [*BearerError] for every refusal. Use
// errors.Is with [ErrMissingToken], [ErrInvalidToken], [ErrInsufficientScope]
// or [ErrInsufficientPermission] for its kind, and with a cause such as
// [ErrExpired] or [ErrAudience] for why a token was invalid. A failure to
// fetch the issuer's keys is [ErrKeysUnavailable], which is not a refusal. A
// call that needs approval is an [*approval.RequiredError].
//
// # Without net/http
//
// Every check the middleware makes is a function of plain values, and every
// answer it writes is data, a pontive.Response with its status, headers and
// body, for a service that holds a request's parts but no http.Request or
// http.ResponseWriter, such as an Envoy external authorization server:
//
//   - [ResourceServer.VerifyAuthorization] verifies an Authorization
//     header's value into the [Principal];
//   - [ReadMCPMessages] reads an MCP request body from bytes, a message or a
//     batch, each tools/call's name and arguments; [CheckMCPHeaders] holds
//     the Mcp-Method and Mcp-Name headers to it; [ArgumentsDigest] is the
//     arguments' digest an approval binds to;
//   - [ResourceServer.CheckToolCall] is the tool gate, its scopes and its
//     approval action check, answering allowed, an approval with its URL,
//     or refused; [ResourceServer.ScopesByTool] is the tool map it reads;
//   - [ErrorResponse] is the middleware's answer for any error, and
//     [ToolErrorResponse] an MCP tool error for one call, by its JSON-RPC
//     id.
//
// [*approval.RequiredError]: https://pkg.go.dev/github.com/pontivehq/pontive-go/approval#RequiredError
package resourceserver
