// Package transactions authorizes a paid call in one request (pontive-spec 56):
// whether the verified caller may do it, and the consume, or the hold, of
// what it costs, on POST /v1/transactions/authorize on the authz host.
//
//	d, err := transactions.New(transactions.Config{}) // PONTIVE_SECRET_KEY: a secret key with the decision role
//	if err != nil {
//		log.Fatal(err)
//	}
//	defer d.Close(context.Background()) // sends the pending settles and releases
//
//	// In a handler behind resourceserver's RequireBearer:
//	p := resourceserver.PrincipalFrom(r.Context())
//	dec, err := d.RequireAndConsume(ctx, p, transactions.ConsumeRequest{
//		Permission:    "invoice_pay",
//		Resource:      transactions.Resource{Type: "invoice", ID: id},
//		Feature:       "ai_credits",
//		Quantity:      "12",
//		TransactionID: r.Header.Get("Idempotency-Key"),
//		Call:          transactions.Call{Name: "POST /v1/invoices/{id}/pay", Arguments: body},
//		Approval:      &transactions.Approval{Summary: "Pay invoice " + id, Details: body},
//	})
//	if err != nil {
//		transactions.WriteError(w, err) // 403, 402, 422, 429 or 503, never the explanation
//		return
//	}
//	// dec.Allowed is true: act.
//
// # One decision
//
// The authorization half is Pontive's check by token: the token verified,
// a delegated agent's authority intersected with its user's, bounded to its
// organization and live, then the approval gate. The entitlement half is
// billing's consume of the feature for the paying Customer, attributed from
// the token alone: the user, the agent acting for them, or the third-party
// client they came through. Every refusal is an error that errors.As
// finds, with the decision attached:
//
//   - [*AuthorizationRefusedError]: not_permitted (with the side of a
//     delegation that refused), delegation_inactive or outside_organization;
//   - [*ApprovalRequiredError]: a person must approve first, or the approval
//     was denied or expired; errors.Is with approval.ErrRequired and the
//     other sentinels;
//   - [*EntitlementRefusedError]: not_entitled, allowance_exhausted, an actor
//     limit and the rest, with the limit.
//
// [WriteError] answers each as an HTTP response, never with the
// explanation, and [ToolResultText] is its MCP tool error's text, the same
// words in every Pontive server SDK: `The tool "pay_invoice" was not run:
// the agent does not hold the permission.` [ErrorResponse] is WriteError's
// answer as data, its status, headers and body, for a caller with no
// http.ResponseWriter; resourceserver.ToolErrorResponse makes the tool
// error's answer. A gateway that decides calls for an upstream, such as an
// Envoy external authorization server, answers with [GatewayErrorResponse]
// and [GatewayToolResultText]: every refusal alike, but any other call the
// API would refuse is 400 invalid_request, "The call could not be decided
// as sent.", and no answer from Pontive is 503 authorization_unavailable,
// where ErrorResponse answers both 500.
//
// A call its caller can fix is a [*CallerError], which says what to change
// in words written for the caller, and which every writer answers alike:
// 400 invalid_request with its Message, and the tool error `The tool
// "pay_invoice" was not run: it could not be decided: the call's query
// string does not decode.`. The SDK returns one for a transaction id that
// is not 1 to 128 printable ASCII characters, an idempotency_key argument
// named twice, a query or arguments that do not decode, and arguments or
// approval details RFC 8785 cannot canonicalize; a build function returns
// one to say what else the caller must change. Any other ErrInvalidRequest,
// such as a request without a Permission, is the server's own to fix. No
// answer carries an error's own text, which is for the server's log: the
// middleware logs it to [Config].Logger, and a gateway logs the error it
// was handed.
//
// The decision always asks Pontive, never the token's claims, so a revoked
// delegation stops paying at once (56 D8). It names the API the token was
// verified for, the principal's Audience, as audience, so Pontive refuses a
// token minted for another API of the instance too (pontive-spec 58 §12
// finding 2). The Scopes of a request are
// tested first, against the verified principal: a token without one is an
// [*InsufficientScopeError], 403 insufficient_scope, with nothing asked, so
// no approval is spent on a call its scopes refuse (56 D7).
//
// # Retries
//
// A TransactionID is the call's, fixed when it is made and the same on
// every retry of it; the SDK never generates one, and a request without one
// is [ErrTransactionIDRequired], with nothing asked. The authorization half is
// decided again on each retry, so a revocation is honoured; the
// entitlement half replays the first consume or hold, so a retry never
// charges twice. A 429 consume_busy is retried after its Retry-After, up to
// the context's deadline (or [Config].BusyTimeout without one); one still
// busy matches management.ErrConsumeBusy.
//
// A replay must be the same call, soon, and rarely (pontive-spec 56 §5.5,
// 58 §12 finding 1). Every decision sends the [Call] it pays for as
// call_digest: a tool's name and arguments, or a route's method and path
// template, "POST /v1/invoices/{id}/pay", and by default its path
// parameters and query ([RouteCall]). A transaction id first decided for
// another call is [ErrIdempotencyKeyReused]; one replayed more than 3
// times, or 24 hours after its first decision, is
// [ErrIdempotencyKeyExhausted]. Both are 422 with the code, nothing is
// consumed or held, and the call must not run: send it again with a new
// key. The digest is RFC 8785 canonical JSON, as an approval's details
// digest is, the same in every Pontive server SDK and in Pontive Tollgate;
// testdata/call-digest-vectors.json holds the shared vectors.
//
// # Holds
//
// A call priced only after it runs, such as one that calls a model, holds
// its worst case first with [Client.RequireAndHold], then settles what it
// used, or releases the hold when it did not run:
//
//	h, err := d.RequireAndHold(ctx, p, transactions.HoldRequest{
//		Permission: "report_generate", Resource: transactions.Resource{Type: "report", ID: id},
//		Lines:         []transactions.Line{{Feature: "ai_credits", Quantity: "500"}},
//		TransactionID: requestID,
//	})
//	// … run the call, then:
//	_ = h.Settle(transactions.SettleLine{Feature: "ai_credits", Quantity: "212"})
//
// Settle and Release return at once: they are sent in the background, off
// the response path, retried by the hold's id until billing answers, the
// hold expires, or Close's context ends; a failure reaches
// [Config].OnError. When a hold-mode decision is refused by authorization,
// the transaction's hold is released in the background by transaction id,
// since a retry after a lost answer may have left the first attempt's hold
// held (56 §5.5).
//
// # When billing does not answer
//
// A decision whose authorization half answered but whose billing half did
// not (503 entitlement_unavailable) goes ahead only when the feature's
// on_unavailable, as this process last saw it for the same Customer in an
// earlier decision's answer, is allow; it is refused, an
// [*UnavailableError], when it is deny or was never seen. A call let
// through is [Decision].Unavailable, and its usage is recorded in the
// background once billing answers, by billing's record-only consume, which
// records without deciding: in consume mode one under its transaction id,
// for a hold one per settle line under {transaction_id}:{n}, each with the
// call's call_digest, which billing compares though the record-only consume
// is not counted as a replay. Each is the id a consume or a settle that did
// land stored its event under, so the usage is never counted twice. A hold's lines all recorded, the hold a lost
// answer may have left is released by its transaction id, so it never
// expires at its held amounts. [Client.PendingLateWrites] is how many such
// writes the process holds in memory, for a gauge or a drain.
// Authorization that does not answer always refuses.
//
// # HTTP and MCP
//
// [Client.ConsumeMiddleware] and [Client.HoldMiddleware] hold a net/http
// route to one paid call, behind resourceserver's RequireBearer, and name
// the call by the http.ServeMux pattern the request matched when the
// request build makes sets none; a server that matched the route itself,
// such as a gateway, names it with [RouteCallFor]. The MCP adapter is resourceserver/mcpsdk's
// ToolTransactions, a per-tool map: its call is the tool's name and arguments,
// and its transaction id the map's, else the call's idempotency_key
// argument ([IdempotencyKeyArgument], [ToolTransactionID]), else
// [SessionTransactionID]: "{h}:{id}", h the first 32 lowercase hex
// characters of the SHA-256 of the MCP session id, whatever its length, and
// id the JSON-RPC request id.
//
// # The key
//
// The client calls with a secret key of the decision role: sys:authz:check,
// sys:billing:check, sys:meter:ingest and instance:read (pontive-spec 56
// D3), the same key the billing package sends usage with. Explain needs
// sys:authz:explain besides.
package transactions
