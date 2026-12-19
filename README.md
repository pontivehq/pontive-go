![Pontive SDK for Go](https://raw.githubusercontent.com/pontivehq/pontive-go/main/.github/assets/banner.png)

# Pontive SDK for Go

[![Go Reference](https://pkg.go.dev/badge/github.com/pontivehq/pontive-go.svg)](https://pkg.go.dev/github.com/pontivehq/pontive-go)

Server-side [Pontive](https://www.pontive.com) for Go: protect an API or an MCP server with Pontive access tokens, sign users in to a web app on its server, check permissions for a verified caller, bill its usage to the right Customer, and manage your instance through the management API.

```sh
go get github.com/pontivehq/pontive-go/resourceserver   # an API or MCP server
go get github.com/pontivehq/pontive-go/serverauth       # sign-in and sessions
```

Get the package you import, not the module root: that also records go-jose in `go.sum`, so the first
build works. After a bare `go get github.com/pontivehq/pontive-go`, run `go mod tidy` once your code imports it.

Go 1.25 or later. One dependency, [`go-jose`](https://github.com/go-jose/go-jose); `resourceserver/mcpsdk` adds the [official MCP Go SDK](https://github.com/modelcontextprotocol/go-sdk), which a program that does not import it never builds.

| Package | For |
| --- | --- |
| [`resourceserver`](https://pkg.go.dev/github.com/pontivehq/pontive-go/resourceserver) | APIs and MCP servers that accept Pontive access tokens: `net/http` middleware, the verified `Principal`, scope/role/permission requirements, protected resource metadata (RFC 9728), per-tool MCP scopes. |
| [`resourceserver/mcpsdk`](https://pkg.go.dev/github.com/pontivehq/pontive-go/resourceserver/mcpsdk) | MCP servers on the official MCP Go SDK: the bearer middleware with the principal in the tool's request, every `tools/call` held to its scopes and approval gate, the approval page and a provider token's `/connect` page sent by URL-mode elicitation, and paid tools decided from a per-tool map. |
| [`serverauth`](https://pkg.go.dev/github.com/pontivehq/pontive-go/serverauth) | Web apps: sign-in, callback, sign-out and organization switching routes, embedded sign-in on the app's own pages, an encrypted session cookie, safe token refresh. |
| [`authz`](https://pkg.go.dev/github.com/pontivehq/pontive-go/authz) | Permission checks and listings for a verified principal, delegated agents included (AuthZEN). |
| [`resourcefilter`](https://pkg.go.dev/github.com/pontivehq/pontive-go/resourcefilter) | Your own tables filtered by access: which rows of a type a user, an agent or a service account may see, asked once and rendered as SQL for Postgres, MySQL and SQLite, with why a row is shown. |
| [`resourcefilter/gormfilter`](https://pkg.go.dev/github.com/pontivehq/pontive-go/resourcefilter/gormfilter) | A resource filter as GORM scopes, `Where` and `Select` with the action columns, for GORM on Postgres, MySQL and SQLite, importing no GORM. |
| [`approval`](https://pkg.go.dev/github.com/pontivehq/pontive-go/approval) | Agent approvals: the "approval required" error, the details digest, and CIBA for agents that ask a person in advance. |
| [`providertoken`](https://pkg.go.dev/github.com/pontivehq/pontive-go/providertoken) | A user's provider token (Google, Slack, …) from their connected account, for an agent acting for them or a registered API's backend, with the link to send the user to when they must connect the account or have the release approved. |
| [`billing`](https://pkg.go.dev/github.com/pontivehq/pontive-go/billing) | Usage billed to a verified caller's organization and attributed to who used, the user, the agent acting for them or the third-party client they came through: batched usage events, entitlement checks and consumes. |
| [`billing/ai`](https://pkg.go.dev/github.com/pontivehq/pontive-go/billing/ai) | LLM calls made with the OpenAI and Anthropic Go SDKs metered for the verified caller: an `http.RoundTripper` that holds the worst case before the provider is called, counts tokens near a limit, and settles the tokens used, streamed or not, off the response path. |
| [`transactions`](https://pkg.go.dev/github.com/pontivehq/pontive-go/transactions) | A paid call authorized in one request: whether the verified caller may do it, its approval, and the consume or the hold of what it costs, with typed refusals, `net/http` middleware and holds settled off the response path. |
| [`management`](https://pkg.go.dev/github.com/pontivehq/pontive-go/management) | The management API client: users, organizations, apps, roles, webhooks, billing and the rest, one method per operation. |

It is the Go counterpart of [`@pontive/server`](https://www.npmjs.com/package/@pontive/server): the same options, the same `PONTIVE_*` environment variables, the same error codes and the same session cookie format.

## Protect an API

```go
rs, err := resourceserver.New(resourceserver.Config{
	Issuers:  []string{"https://acme.auth.us.pontive.app"}, // the instance's auth domain(s)
	Resource: "https://api.acme.com",                       // the API's identifier, as registered
	Scopes:   resourceserver.ScopeKeys("files:read", "files:write"),
})
if err != nil {
	log.Fatal(err)
}

read := rs.RequireBearer(resourceserver.BearerOptions{Scopes: []string{"files:read"}})
mux := http.NewServeMux()
mux.Handle("GET /files", read(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	p := resourceserver.PrincipalFrom(r.Context())
	fmt.Fprintf(w, "hello %s in %s", p.Sub, p.OrgID)
})))

// WellKnown serves /.well-known/oauth-protected-resource and passes everything else on.
http.ListenAndServe(":8080", rs.WellKnown(mux))
```

Tokens are verified locally against the issuer's cached keys: `typ` `at+jwt`, `iss`, `aud`, `exp`/`nbf` with 60 seconds of leeway, and an asymmetric signature (`RS256`, `PS256` or `ES256`; never `none` or HMAC). A missing or failing token gets `401` with the `WWW-Authenticate` challenge OAuth and MCP clients follow; a valid token without a required scope gets `403 insufficient_scope`.

`BearerOptions` also takes `Roles` and `Permissions` (every one must be held; a miss is `403 insufficient_permission`). A permission that needs a person's approval is checked with Pontive (see [Approvals](#approvals)).

**Delegated principals.** A token an agent holds for a user (`act.sub` is `agt_…`) is `IsDelegated`: `Sub` is the user, `Actor` is the agent, and its authority is the intersection of both. Never read or write your data by `Sub` alone for one; check by token with `authz`.

**Errors.** `Verify` and `VerifyToken` return a `*resourceserver.BearerError`. Use `errors.Is` with `ErrMissingToken`, `ErrInvalidToken`, `ErrInsufficientScope` or `ErrInsufficientPermission`, and with a cause such as `ErrExpired`, `ErrAudience` or `ErrIssuer`. A failure to fetch the issuer's keys is `ErrKeysUnavailable` (the middleware answers `503`).

### chi, echo and gin

The middleware is `func(http.Handler) http.Handler`, so chi (`r.Use`, `r.With`) and echo (`e.Use(echo.WrapMiddleware(rs.RequireBearer()))`) take it as it is. Gin needs eight lines:

```go
func ginMiddleware(m func(http.Handler) http.Handler) gin.HandlerFunc {
	return func(c *gin.Context) {
		passed := false
		m(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			passed = true
			c.Request = r
			c.Next()
		})).ServeHTTP(c.Writer, c.Request)
		if !passed {
			c.Abort()
		}
	}
}

r.GET("/files", ginMiddleware(rs.RequireBearer()), func(c *gin.Context) {
	p := resourceserver.PrincipalFrom(c.Request.Context())
	c.JSON(200, gin.H{"caller": p.Sub})
})
```

### MCP servers

With the official [MCP Go SDK](https://github.com/modelcontextprotocol/go-sdk), mount `rs.RequireBearer()` first, then `rs.RequireToolScopes()` to refuse a `tools/call` the token holds no scope listing the tool for (pontive-spec 44 §12), then `mcpsdk.Bearer(rs)`, the MCP SDK's bearer middleware over the resource server, which hands the tools the principal. `mcpsdk.ToolScopes(rs)` holds every call to the same scopes and to its approval gate inside the server (see [Approvals](#approvals)):

```go
rs, _ := resourceserver.New(resourceserver.Config{
	Issuers:  []string{"https://acme.auth.us.pontive.app"},
	Resource: "https://mcp.acme.com/mcp",
	Scopes: []resourceserver.Scope{ // as the dashboard lists them, tools included
		{Key: "files:read", Tools: []resourceserver.Tool{{Name: "read_file"}}},
		{Key: "files:write", Tools: []resourceserver.Tool{{Name: "write_file"}}},
	},
})

server := mcp.NewServer(&mcp.Implementation{Name: "acme-files", Version: "1.0.0"}, nil)
server.AddReceivingMiddleware(mcpsdk.ToolScopes(rs))
// server.AddTool / mcp.AddTool …

handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
// RequireBearer verifies the token and answers 401 itself; RequireToolScopes then refuses a
// tools/call the token holds no listing scope for (403 insufficient_scope, before the transport,
// which a client steps up from), leaving the approval gate to ToolScopes; mcpsdk.Bearer hands
// the tools the principal.
scopes := rs.RequireToolScopes(resourceserver.ToolScopesOptions{Approvals: resourceserver.ToolApprovalsHandler})
mux := http.NewServeMux()
mux.Handle("/mcp", rs.RequireBearer()(scopes(mcpsdk.Bearer(rs)(handler))))
http.ListenAndServe(":8080", rs.WellKnown(mux))

// In a tool: mcpsdk.PrincipalFrom(req)
```

`RequireToolScopes` reads the principal `RequireBearer` puts in the request's context; the MCP SDK's middleware never puts it there, so behind that middleware alone `RequireToolScopes` answers every call `500`. A verifier of your own works with `ToolScopes` when it puts the principal in `TokenInfo.Extra[mcpsdk.PrincipalKey]`. [`examples/mcp`](examples/mcp) is this server, with a test that runs it.

`MetadataFetch` reads the metadata and the tool map from Pontive instead (`GET /v1/apis/{api_id}`), and `AuthorizationServerMetadataProxy` serves `/.well-known/oauth-authorization-server` for older MCP clients.

`RequireToolScopes` refuses `400` a body JSON readers read differently, which no MCP client sends: a member such as `method` or `name` named twice or in another case, or data after the message. An MCP server that read such a body another way would otherwise run a call the middleware did not check.

### Without net/http

Every check the middleware makes takes plain values, and every answer it writes is a `pontive.Response`, its status, headers and body, for a service that holds a request's parts but no `http.Request`, such as an Envoy external authorization server:

```go
p, err := rs.VerifyAuthorization(ctx, authorizationHeader) // the *resourceserver.Principal
if err != nil {
	answer := resourceserver.ErrorResponse(err) // 401 with the challenge, 403, or 503
	// send answer.Status, answer.Header and answer.Body
}
msgs, err := resourceserver.ReadMCPMessages(body) // a message or a batch; ErrAmbiguousJSONRPC is refused
call := msgs.Messages[0] // here a tools/call: call.ToolCall is set
err = resourceserver.CheckMCPHeaders(headers, call) // Mcp-Method and Mcp-Name against the body
check, err := rs.CheckToolCall(ctx, p, call.ToolCall.Name, call.ToolCall.Arguments)
switch {
case check.Approval != nil: // a tool error naming the approval URL
	answer = resourceserver.ToolErrorResponse(call.ID, check.Approval.ToolResultText())
case check.Refusal != nil:
	answer = check.Refusal.Response()
}
```

`resourceserver.ArgumentsDigest` is the digest an approval binds a call's arguments to, `rs.ScopesByTool` the tool map, and `transactions.ErrorResponse(err)` a decision's answer as `transactions.WriteError` writes it.

## Sign users in to a web app

For a confidential (`web`) app with a client secret. Everything but `BaseURL` comes from `PONTIVE_ISSUER`, `PONTIVE_CLIENT_ID`, `PONTIVE_CLIENT_SECRET` and `PONTIVE_SESSION_SECRET` (32+ random characters).

```go
auth, err := serverauth.New(serverauth.Config{BaseURL: "https://app.acme.com"})
if err != nil {
	log.Fatal(err)
}

mux := http.NewServeMux()
mux.Handle("GET /dashboard", auth.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	s := serverauth.SessionFrom(r.Context())
	fmt.Fprintf(w, "hello %s", s.User.Email) // s.AccessToken calls APIs as the user
})))

// Serves /api/auth/login, /callback, /logout, /switch-organization and the
// widgets' /api/auth/v1/frontend/…, and refreshes the session ahead of every
// other request.
http.ListenAndServe(":3000", auth.Middleware(mux))
```

Register `https://<your origin>/api/auth/callback` as a redirect URI and `https://<your origin>/` as a post-logout redirect URI on the app (`AfterSignOutPath`). Link to `auth.LoginPath(returnTo)` and `auth.LogoutPath()`.

- **Refresh.** `Middleware` refreshes the access token shortly before it expires and forwards the refreshed cookie to your handler on the same request. Concurrent requests share one refresh, and a request still holding the old cookie a moment later gets the same result, so refresh-token rotation never signs anyone out. `GetSession` only reads.
- **Nothing in the page.** Both tokens live in an `HttpOnly` cookie encrypted with your session secret (JWE `dir` + `A256GCM`), the same format `@pontive/server` writes.
- **Claims.** `Session.Claims` is every claim of the access token, the claims template's included; check a claim's type before using it.
- **Embedded sign-in.** The sign-in and sign-up widgets can run on your own pages: render `<pont-provider>` from `auth.ProviderProps()` (`mode="server"`, `domain="/api/auth"`). The widgets reach the frontend API through `/api/auth/v1/frontend/…`, which `Middleware` forwards to the issuer, so you run no auth proxy. Each flow's start, accepted only from a page on your origin, is bound to an authorization request the server pushes with the client secret, and the flow ends with a code at `/api/auth/callback`: no token reaches the page. Signing out revokes such a session's refresh token. Behind more than one proxy, set `ProxyHops` (or `PONTIVE_PROXY_HOPS`; default 1) so the auth server sees each user's address rather than your server's.
- **A failed sign-in.** It lands on the SDK's error page, `/api/auth/error`: what to do, the error's code and Try again. The authorization server's description goes to the logger, never the page. An app with its own sign-in page sets `SignInPath`, and its failed sign-ins land there with `?error=`, as an embedded sign-in's always do.
- **Organizations (B2B).** `Session.Organization` is `{ID, Roles, Permissions}` or nil. Start a sign-in in one with `/api/auth/login?organization_id=…`; move the session with `auth.SwitchOrganizationPath(id, returnTo)`. A refused switch comes back with `?organization_error=not_a_member`.
- **Invitations.** `/api/auth/login` passes `organization_id`, `login_hint` and `invite_token` from its query on to the authorization request. It can be the app's Sign-in URL (`initiate_login_uri`): an invitation's link lands the invitee there with `invite_token`, and the sign-in page's flow accepts the invitation as they sign in or sign up.
- **Your API.** An app that calls an API of yours (a registered API) signs in for it: `Config{API: &serverauth.API{Resource: os.Getenv("PONTIVE_API_IDENTIFIER"), Scopes: []string{"read"}}}`. Sign-in then sends the identifier as the RFC 8707 `resource`, so `Session.AccessToken` is addressed to the API and refreshed for it; send it as `Authorization: Bearer`. One API per sign-in.
- **Without a client secret** (a public app, `spa` or `native`, on the browser SDK), the server reads the access token cookie the auth server keeps current through the [auth proxy](https://www.pontive.com/docs/sdk/auth-proxy), and sends a lapsed page navigation through the auth server's session handshake. The browser signs in and refreshes.

Run `npx pontive@latest init` in the Go module's directory: it creates a development instance without an account and writes the variables to `.env.local`; load that file into the environment (`set -a; . ./.env.local; set +a`) before starting the server. The SDK reads the process environment only.

## Check permissions

```go
az, err := authz.New(authz.Config{
	ManagementURL: "https://api.us.pontive.com", // the authz host is https://authz.us.pontive.com
	Issuer:        "https://acme.auth.us.pontive.app",
	Credential:    pontive.ClientCredentials{ClientID: "sa_…", ClientSecret: os.Getenv("AUTHZ_CLIENT_SECRET")}, // holds sys:authz:check
})

ok, err := az.Check(ctx, principal, "doc:write", authz.Resource{Type: "doc", ID: docID}, authz.CheckOptions{Scopes: []string{"docs:write"}})
answers, err := az.CheckBatch(ctx, principal, items) // []authz.Decision{Allowed, Err}
page, err := az.ListAccessible(ctx, principal, authz.ListParams{ResourceType: "doc", Permission: "doc:read"})
kept, err := authz.FilterAccessible(ctx, az, principal, chunks, func(c Chunk) string { return c.DocID },
	authz.FilterOptions{ResourceType: "doc", Permission: "doc:read"}) // permission-aware RAG
```

`CheckOptions.Scopes` are tested first, against the verified principal: a token without one is denied with nothing asked. A delegated principal is checked by token, as the (user, agent) pair; anything else by subject (an action check, below, by token). A check by token names the API the token was verified for, `Principal.Audience`, the resource server's `Resource`, as `subject.properties.audience`, so Pontive refuses a token minted for another API too. A denial is `false`; a refused request is an `*authz.Error` (`errors.Is` with `ErrInvalidToken`, `ErrActorInvalid`, `ErrActorRefused`, `ErrDelegatedPermissionRequired`, `ErrForbidden`). The credential can also be `pontive.SecretKey(os.Getenv("PONTIVE_SECRET_KEY"))` or a `pontive.TokenFunc`.

`az.Evaluate` is `Check` with the answer in full, `authz.Evaluation{Allowed, Reason, RefusedSide, MissingScopes}`: why a denied check was denied, such as `not_permitted` by the `actor` side of a delegation, so a refusal can say so. A check the authz host did not answer is an `*authz.UnavailableError` there (`errors.Is` with `authz.ErrUnavailable`), an action check's too.

## Filter your own tables

When you keep your own copy of your organizations and resources, such as a `docs` table or a vector store's chunks, `resourcefilter.Get` asks Pontive which of them a user, an agent or a service account may see, once, and gives it as SQL for your own query (`POST /v1/resource-filters` on the authz host, pontive-spec 60):

```go
client, err := management.New(management.Config{}) // PONTIVE_SECRET_KEY

filter, err := resourcefilter.Get(ctx, client, &management.ResourceFilterRequest{
	Subject:  &management.AuthZENSubject{Type: management.Ptr("user"), ID: management.Ptr(userID)},
	Action:   &management.AuthZENAction{Name: management.Ptr("doc:read")},
	Resource: &management.AuthZENResource{Type: management.Ptr("doc")},
	Context: &management.ResourceFilterContext{
		IdentifyBy: &management.ResourceFilterIdentifyBy{ // name rows by your own ids
			Organizations: management.Ptr("external_id"),
			Resources:     management.Ptr("external_id"),
		},
		MoreActions: []string{"doc:update"}, // up to 5, each a column in Select
	},
}, resourcefilter.GetOptions{})

q, err := filter.SQL(resourcefilter.SQLOptions{
	Dialect: resourcefilter.Postgres, // or MySQL, SQLite
	Columns: resourcefilter.Columns{ID: "d.id", Organization: "d.org_id", Ancestors: "d.ancestor_ids"},
	Actions: []resourcefilter.ActionColumn{{Action: "doc:update", Alias: "can_update"}},
})
rows, err := pool.Query(ctx, "SELECT d.*, "+q.Select+" FROM docs d WHERE "+q.Where, q.Params...)
```

Every value is a parameter, `Params` in the order of `Select` then `Where`; a Postgres query with its own parameters first starts ours at `ParamStart`. In Postgres each list is one `resourcefilter.TextArray` parameter, a `driver.Valuer` whose value is Postgres's array literal, which pgx, lib/pq and GORM all bind as one `text[]` (`ExpandLists` writes a placeholder per value instead). Each action column is `(…) IS TRUE`: true or false, never NULL, even for a row whose organization or ancestors column is NULL. The answer is `all`, `none`, or conditions on organizations, subtrees and resources, and the helper renders each:

- **The columns it needs.** `ID`, the row's Pontive id or `external_id`; `Organization`, its organization's; `Ancestors`, the ids of the resources above it, root side first (a `text[]` in Postgres, a JSON array in MySQL and SQLite). Where your copy names resources by **external id**, an ancestor is `type:external_id`, such as `folder:12`, because an external id is unique only within its type: a folder `12` and a project `12` are different ancestors. Pontive ids are unique, so they stay bare. A copy that keeps only a parent column gives `Parent` and a `Hierarchy` (`{Table, ID, Parent, Type}`) instead, and the helper walks it with a recursive query. A condition whose column you did not give is refused, a `*resourcefilter.Error` with `Code` `missing_column`: the helper never admits more than the answer does.
- **Ids are compared as stored.** In MySQL, give the copy's id, organization and parent columns a binary collation, `utf8mb4_bin` or `utf8mb4_0900_bin`: MySQL's default, `utf8mb4_0900_ai_ci`, ignores case and accents, so `org_id IN ('acct-7')` would also admit the rows of `ACCT-7`, another organization. The helpers write no `COLLATE`, which would lose the column's index. Postgres and SQLite compare as stored already, and so does MySQL's `JSON_OVERLAPS`.
- **Suspended organizations are excluded for you.** When the answer is everything, it names the suspended organizations and the SQL leaves them out. If you keep each organization's status yourself, ask with `context.exclude_suspended: false` and exclude them in your own query.
- **Why a row is shown.** `filter.Explain(resourcefilter.ExplainRow{ID, Organization, Ancestors})` names the entry that admits it, with its roles, or `nil`; with an action, `filter.Explain(row, "doc:update")`, that action's filter. Why a row is not shown is `POST /v1/authz/explain`.
- **Keeping it.** An answer may be kept for its `max-age` (10 s). Pass it back as `GetOptions.Previous` and Pontive answers `304` when nothing changed, which gives you the same filter: `resourcefilter.Get(ctx, client, req, resourcefilter.GetOptions{Previous: filter})`. `resourcefilter.FromResponse(resp)` reads an answer the management client fetched some other way, and `resourcefilter.Parse(body)` a body you hold.

A filter decides what a list, a search or a retrieval shows. **Opening, changing, deleting, sharing or exporting a row, and any tool an agent calls on one, takes a live check** (`az.Check`), as a row may have changed since the filter was made.

Every helper fails closed: a `kind` or a field it does not know, or a condition it cannot render, is a `*resourcefilter.Error` (`unknown_kind`, `unknown_field`, `invalid_answer`, `missing_column`, `unmapped_type`, `unknown_action`, `invalid_option`) instead of being left out. The package renders [the resource filter corpus](resourcefilter/testdata/resource-filter-vectors.json) byte for byte, the answers, options, rows and SQL every Pontive server SDK shares, and its tests run every case through the GORM scopes on SQLite, Postgres and MySQL.

### Query builders

A builder that numbers `?` itself and adds the select and the where apart, as GORM, squirrel, Bun and goqu do on Postgres, takes `Placeholders: resourcefilter.Question`, `?` in every dialect (`Dollar`, `$1`, is Postgres's default; `ParamStart` numbers Dollar's only), and binds `SelectParams` with `Select` and `WhereParams` with `Where`, each where its fragment goes. `Params` is the two together, for a query written whole: with `?`, a list bound in the other fragment's place gives another query, without an error.

### GORM

`resourcefilter/gormfilter` applies a filter as two scopes: `Where`, the rows the action admits, ANDed with your own conditions, and `Select`, your columns then the action columns. It imports no GORM, so pontive-go never sets your GORM's version: the scopes are generic over the part of `*gorm.DB` they use, written `[*gorm.DB]`, which Go cannot infer. The database is read from GORM's dialector: `postgres`, `mysql` or `sqlite`.

```go
opts := gormfilter.Options{
	Columns: resourcefilter.Columns{ID: "docs.id", Organization: "docs.org_id", Ancestors: "docs.ancestor_ids"},
	Actions: []resourcefilter.ActionColumn{{Action: "doc:update", Alias: "can_update"}},
}

var total int64
err := db.Model(&Doc{}).Where("title LIKE ?", q).
	Scopes(gormfilter.Where[*gorm.DB](filter, opts)).
	Count(&total).Error

var docs []Doc // CanUpdate bool `gorm:"->;-:migration"`
err = db.Model(&Doc{}).Where("title LIKE ?", q).
	Scopes(gormfilter.Select[*gorm.DB](filter, opts, "docs.*"), gormfilter.Where[*gorm.DB](filter, opts)).
	Order("docs.id").Limit(20).Find(&docs).Error
```

- **Columns are SQL as GORM's FROM names the table:** `docs.org_id` for `db.Model(&Doc{})` on the `docs` table, `d.org_id` for `db.Table("docs d")`.
- **GORM's `Select` replaces any earlier one,** so give `gormfilter.Select` every column the query reads, such as `"docs.*"`. Count with `gormfilter.Where` alone.
- **Scan each action column into a `bool`:** it is true or false.
- **A filter that cannot be applied fails the query.** The scope adds the `*resourcefilter.Error` with `AddError`, so GORM runs nothing and the query's `Error` is it (`errors.As`), and adds `1=0`, so the query could never run wide. A dialector other than the three is refused the same way.
- **Without the scopes, never give GORM the `Dollar` fragment or a `[]string`.** GORM numbers only `?`, so a `?` of yours before our `$1` collides; it expands a `[]string` into `($1,$2)`, and given one in `Select` it wrote a value into the SQL's text. Render with `Placeholders: resourcefilter.Question` and pass `SelectParams` to `Select` and `WhereParams` to `Where`, as the scopes do.

## Approvals

A customer can require a person's approval before an agent or a third-party client (Claude, ChatGPT, Cursor) does something: pay an invoice, run a destructive MCP tool. The check then answers **approval required** with a link; Pontive reaches the approver, who approves on a Pontive page, and the caller's retry is allowed, once or for a short window.

**Permissions.** A gated permission is in the token's `approval_permissions`, never in `permissions`, so code reading claims fails closed. `BearerOptions.Permissions` and `rs.HasPermission` make the action check for it; `authz.Check` does for a resource when you pass `CheckOptions.Approval`. Make it right before acting: it spends a ready approval.

```go
digest, _ := approval.Digest(map[string]any{"invoice": "INV-0042", "amount": 2500, "currency": "AUD"})
ok, err := az.Check(ctx, p, "invoice_pay", authz.Resource{Type: "invoice", ID: id}, authz.CheckOptions{
	Approval: &approval.Context{Summary: "Pay invoice INV-0042, $2,500.00 to Globex", DetailsDigest: digest},
})
var ar *authz.ApprovalRequiredError // = approval.RequiredError
if errors.As(err, &ar) {
	ar.WriteResponse(w) // 403 {"error": {"code": "approval_required", "approval_request_id", "approval_url", "retry_after"}}
	return
}
```

`errors.Is` tells the reason: `approval.ErrRequired`, `ErrDenied`, `ErrExpired` (a retry asks again), `ErrQueueFull`, `ErrRateLimited`, `ErrLimitReached`, `ErrUnavailable`. Only a check with `CheckOptions.Approval` makes or spends a request: a plain check, `CheckBatch` (per item, `Decision.Err`) and listings only report one, and `FilterAccessible` leaves such items out (`FailOnApprovalRequired` to get the error instead).

**MCP tools.** A tool reached through a scope in the token's `approval_scopes` is gated: one action check by token, naming the scope on the API (`sys_api`), with the SHA-256 digest of the call's canonical arguments and a summary ("Call {tool title}" unless `ToolSummaries` writes one). Every other tool call stays local.

- **In the server** (`mcpsdk.ToolScopes`, with `RequireToolScopes` in its `ToolApprovalsHandler` layer, as [above](#mcp-servers)): while the person must approve, a client that declared URL-mode elicitation is asked to open the approval page, and once it answers the check is made once more, pinned to the approval request (`ToolCallOptions.RequestID`); the tool runs if the person approved by then. A client on MCP 2025-11-25 or earlier is sent `elicitation/create` (`mode: "url"`) during the call; one on 2026-07-28 gets an input-required result carrying it, and its retry carries the answer. Otherwise, or when the retry still waits, the call's result is a tool error naming the approval URL, and the agent's next identical call goes through once approved.
- **Before the transport** (`RequireToolScopes` in its default layer): the agent gets a tool error result naming the approval URL, with no elicitation; a call let through there is not asked about again by `ToolScopes`.

A tool that needs a user's provider token and gets an `*providertoken.InteractionRequiredError` returns it, and `ToolScopes` elicits its link the same way ([Provider tokens](#provider-tokens)).

A call is gated once, however many rounds its tool takes. On MCP 2026-07-28 a tool that asks the client for input answers input required, and the client calls again with the answers and the result's `requestState`, a new request each round. Once the gate let the call through, `ToolScopes` seals the tool's `requestState` in a continuation: an HMAC binding the API, the principal, the tool and the digest of its arguments, good for five minutes (`resourceserver.ContinuationTTL`) and one round. The next round echoes it and is let through in either layer with no second check, so a one-call approval is spent once; the tool gets its own state back. A continuation that is stale, replayed, altered, or echoed on another call (other arguments, tool or principal) is checked as a new call. Behind other MCP libraries, seal it yourself with `rs.ContinueToolCall` and hand the tool `resourceserver.ToolCallState(requestState)`.

The continuation key is derived from the approvals credential (the secret key, or client credentials), so replicas sharing it open each other's continuations; with a `pontive.TokenFunc` the key is the process's own, and a round another replica takes is checked again. Each continuation is marked used in the process's memory: behind a load balancer, set `Approvals.Continuations` to a store the replicas share, so a replay to another replica within the five minutes is caught too.

A denial, an expiry, a limit (with `retry_after` when Pontive sent one) and an approval that cannot be asked for are tool errors too.

```go
rs, _ := resourceserver.New(resourceserver.Config{
	Issuers:  []string{"https://acme.auth.us.pontive.app"},
	Resource: "https://mcp.acme.com/mcp",
	Scopes:   scopes,
	Approvals: &resourceserver.Approvals{
		Credential: pontive.SecretKey(os.Getenv("PONTIVE_SECRET_KEY")), // holds sys:authz:check; the default
		APIID:      "api_123",                                        // or MetadataFetch.APIID
	},
})
```

Without a credential (or, for tools, the API id), or when the authz host refuses the credential, fails, answers something unreadable or cannot be reached, a gated call is refused `approval_unavailable`: a rule is never optional. The same holds for `authz.Check` with `CheckOptions.Approval`; a token Pontive answers `invalid_token` for stays a 401. `authz.Evaluate` answers such a check `*authz.UnavailableError` instead, for an action check that guards a permission and not only an approval, whose caller answers it authorization unavailable.

**Agents asking first (CIBA).** An agent that knows it needs approval asks in advance and gets a token once the person approves:

```go
ciba, _ := approval.NewCIBA(approval.CIBAConfig{Issuer: issuer, ClientID: "agt_…", ClientSecret: secret}) // or ClientAssertion
token, err := ciba.RequestApproval(ctx, approval.BackchannelRequest{
	LoginHint: "user_…", OrganizationID: "org_…",
	Action:    approval.PermissionAction("invoice", "invoice_pay"),
	Resource:  &approval.Resource{Type: "invoice", ID: "res_inv42"},
	Summary:   "Pay invoice INV-0042, $2,500.00 to Globex", DetailsDigest: digest,
	TokenResource: "https://api.acme.com",
})
```

`RequestApproval` is `Start` (`/oauth2/bc-authorize`) then `Poll` (the token endpoint's CIBA grant, honouring `authorization_pending` and `slow_down`); a denial matches `approval.ErrDenied`, a timeout `approval.ErrExpired`, and a caller that gives up cancels its request. The approval is spent by the resource server's check, not by holding the token.

The release of a user's provider token is an action too: `approval.ConnectionAction("app_…", "google")`, with no `Resource` and no `DetailsDigest`. That approval is spent by the release ([Provider tokens](#provider-tokens)), not by the token CIBA issues. An agent with no registered API asks by calling `providertoken`'s `Get`, which makes the request, and waits by calling it again.

## Provider tokens

A user who connected their Google account to your app lets the app call Google for them. `providertoken` hands that token to your AI agent acting for the user, or to your MCP server's backend acting for the user whose token it received (pontive-spec 62): a token exchange at the instance auth domain, within the admin's ceiling for the caller on the connection, the user's grant to the agent, and any approval a rule asks for. Every release is audited, with the agent as the actor.

```go
tokens, _ := providertoken.New(providertoken.Config{
	Issuer:       "https://acme.auth.us.pontive.app",
	ClientID:     "agt_…", // or the API backend's service account, sa_…
	ClientSecret: secret,  // or ClientAssertion
})
token, err := tokens.Get(ctx, providertoken.Request{
	SubjectToken: delegatedToken, // the agent's own delegated token, the user's token, or DelegationID: "dlg_…"
	AppID:        "app_…",
	Connection:   "google",
	Scopes:       []string{"https://www.googleapis.com/auth/calendar.readonly"},
	Purpose:      "Read Ann's calendar to prepare tomorrow's meeting",
})
var ie *providertoken.InteractionRequiredError
if errors.As(err, &ie) {
	// account_not_connected, reconnect_required, insufficient_granted_scopes or approval_required:
	// send the user to ie.InteractionURI (/connect or /approve), then call Get again.
}
```

- **The answer.** `token.AccessToken` for the provider's API, `ExpiresAt` (zero when the provider set no expiry), `Scopes`, every scope the user granted, which may be more than the call asked for, and `ConnectedAccountID`. Never a refresh token. `Token`'s `String`, `GoString` and `LogValue` never show the token, and no error carries it.
- **Refusals.** `*providertoken.InteractionRequiredError` when the user must act, with `Reason`, `InteractionURI` (empty when no link can serve: a connection that declares no connect scopes is connected by signing in to the app with it), `MissingScopes` and `ApprovalRequestID`. A denied or expired approval is an `*providertoken.OAuthError` matching `approval.ErrDenied` or `approval.ErrExpired`; a limit carries its `ApprovalReason`. Any other refusal is an `*OAuthError` with its `Code`: `invalid_grant` (no live delegation), `unauthorized_client` (no ceiling, or the app or connection unknown), `invalid_scope`, `temporarily_unavailable` (the provider could not refresh the token).
- **Kept for a while.** A release is kept in the client's memory until 60 seconds before it expires and at most 5 minutes, per user and organization (read from the subject token), app, connection and scopes; a token with no expiry 5 minutes. Concurrent `Get`s for one key share one request. Keep one client per credential: each release is an audit entry and a quarter of an M2M token.
- **It cannot be recalled.** Revoking the delegation stops the next release, not a token already released: it works at the provider until it expires, and one that never expires until the user disconnects the account.
- **MCP.** In a tool behind `mcpsdk.ToolScopes`, return the `*InteractionRequiredError` as the tool's error (wrapped or not): a client that declared URL-mode elicitation is asked to open the link and the tool runs once more after it accepts; otherwise the call's result is the tool error `ie.ToolResultText()` words, such as `The user has not connected their google account. Ask them to open https://… to connect it, then call the tool again.`

## Bill usage to the caller

`billing` sends usage and decides entitlements for the principal a resource server verified. `FromToken` fills who used from the token and finds who pays, so per-member and per-agent breakdowns and limits need no extra code.

```go
b, err := billing.New(billing.Config{}) // PONTIVE_SECRET_KEY: a secret key with the decision role
if err != nil {
	log.Fatal(err)
}
defer b.Close(shutdownCtx) // sends what is pending

p := resourceserver.PrincipalFrom(r.Context())
res, err := b.Entitlements.FromToken(p).Consume(ctx, billing.ConsumeRequest{Feature: "ai_credits", Quantity: "12", TransactionID: requestID})
// res.Allowed, res.Reason, res.Warnings
if l := res.ActorLimitReached(); l != nil {
	// an actor limit refused: l.ActorLimitID, l.Source, l.Target, l.Used
}

err = b.Usage.FromToken(p).Track(ctx, billing.Event{
	TransactionID: requestID, // yours, fixed when the usage happens, the same on every resend
	EventType:     "llm_completion",
	Properties:    map[string]any{"model": "gpt-5", "input_tokens": 1830},
})
```

- **Who used.** A user's token is the user, with the third-party client it was issued to (`Principal.ThirdPartyClient`, from the `third_party_client` claim, an `app_` id, never a CIMD URL); an agent's own token is the agent and its running copy; a service account's own token the service account; a token delegated to an agent is the agent, on behalf of the user; a call a service account relayed is the user, `via` the service account, keeping the third-party client. Any other token is sent unattributed. `billing.AttributionOf(p)` is the mapping alone.
- **Who pays.** The Customer you pass, `billing.TokenOptions{CustomerID: "cus_…"}`, whatever the token carries; else the token's organization's Customer. `Check` and `Consume` name the organization as the `subject` and billing resolves it, with no lookup first; `Track` looks it up on the authz host (`GET /v1/entitlements/customer`), since ingest takes a Customer id only, and caches it for five minutes. A token outside any organization, such as an agent's own, or an organization with no Customer is `billing.ErrCustomerUnresolved`, with nothing sent or charged. The SDK never creates Customers.
- **Delivery.** `Track` queues the event and returns. Batches of up to 500 events go at least every second; a 429, a 5xx or a network failure is retried with the same transaction ids, honouring `Retry-After`. An event ingest rejects (`customer_not_found`, `duplicate_mismatch`, …) and a batch that could not be delivered reach `Config.OnError` as a `*billing.RejectedError` or `*billing.DeliveryError`. `Flush` sends what is pending now; `Close` does on shutdown, bounded by its context.
- **Checks and consumes.** `Check` and `Consume` name the same Customer and actor, and answer the API's `Warnings`; a denial is `Allowed: false` with a `Reason`, not an error. A consume is idempotent on its transaction id, so a `429 consume_busy` is retried after its `Retry-After`, as a 5xx is; one still busy after the retries matches `management.ErrConsumeBusy`, and `apiErr.RetryAfter()` says when to try again.
- **Actor limits.** A limit on a member, an agent or third-party clients denies with `Reason` `actor_limit_reached`. The answer's `ActorLimitReached()` is then the actor limit that refused: its id, `Source` (`plan`, `manual` or `customer`), `Target`, `Counts`, `Measure`, `Allowance` and `Used` before the request; otherwise `MeteredLimit()` is the metered feature's. Both read the management client's own `Billing.Entitlements` answers and the end user's `Me.Billing.CheckEntitlement` too. The vendor's limits are `Billing.ActorLimits`; an end customer's, with their `me` token, `Me.Billing.ListActorLimits`, `SetActorLimit` and `DeleteActorLimit`.
- **Without a token.** `b.Usage.Track(ctx, billing.Event{CustomerID: "cus_…", …})` names the Customer itself, and sends `Attribution` as you assert it, for an `external` actor of your own; a key with only the `usage_ingest` role can do this and nothing more.
- **Holds.** `b.Entitlements.FromToken(p).Hold(ctx, billing.HoldRequest{Lines: …, TransactionID: …})` holds a call's worst case before it runs, every line or none; a refusal is `Allowed: false` with a `Reason`. `h.Settle(lines...)`, `h.SettleHeld()` and `h.Release()` return at once and are sent in the background, retried by the hold's id until billing answers or the hold expires; a failure reaches `Config.OnError` as a `*billing.HoldError`, and `Flush` and `Close` wait for them. When billing does not answer, the lines' features' `on_unavailable`, as this process last saw it for the payer, decides: all `allow` is an `Unavailable` hold whose settle records the usage once billing answers, by billing's record-only consume, which records without deciding, one per line under `{transaction_id}:{n}`, the id a settle gives the line's event, so a hold that did land never counts it twice, then the release of that hold by its transaction id, so it never expires at its held amounts; a line billing refuses leaves it to expire instead. Otherwise `billing.ErrUnavailable`. `ReleaseHold(transactionID)` frees a hold that may have landed when billing did not answer.

## Meter LLM calls

`billing/ai` meters the calls your backend makes with the official [OpenAI](https://github.com/openai/openai-go) and [Anthropic](https://github.com/anthropics/anthropic-sdk-go) Go SDKs, or any client that speaks their APIs, for the caller a resource server verified, on the `ai_credits_starter` catalog template's features ([import it](#catalog-templates) first). Give the SDK's HTTP client the transport, and bind each request's context:

```go
hc := &http.Client{Transport: ai.Transport(nil)} // wraps http.DefaultTransport
client := openai.NewClient(option.WithHTTPClient(hc))

ctx := ai.Bind(r.Context(), b.Entitlements.FromToken(p), ai.Preset(ai.PresetStarter))
resp, err := client.Chat.Completions.New(ctx, params)
var refused *ai.RefusedError
if errors.As(err, &refused) {
	// refused before the provider was called: refused.Reason, refused.ActorLimitReached()
}
```

- **What is metered.** A POST to a path ending in `/chat/completions`, `/responses`, `/messages` or `/embeddings`, under any base URL, so Azure OpenAI and gateways that speak those APIs are metered too; not OpenAI's `/threads/{id}/messages`. Anything else passes through. A call whose context has no binding, whose body is not a JSON object or that names no model is sent unmetered with a warning the first time, or refused with an `*ai.UnmeteredError` on an `ai.Strict()` transport.
- **One blocking call.** Each attempt holds its worst case for the caller's Customer, attributed as the token attributes it, a line per feature the binding meters, all on the usage event type `llm_call`: the input at an estimate, the UTF-8 bytes of its text ÷ 3 plus 1,600 tokens per image, audio, file or document part, the cached and cache-write input at a token each, so the settle may name them, and the output at the request's maximum, or 4,096 when it names none. The hold is the only call made before the provider's.
- **Counting near a limit.** When the hold is refused for an amount, or allowed near a limit (`estimate_margin` 0.5), the provider's free count endpoint gives the exact input, under the call's own credentials, and the call is held again with it: Anthropic's `POST /v1/messages/count_tokens`, OpenAI's `POST /v1/responses/input_tokens`. A count at or above a refused estimate is not held again. Chat Completions, Embeddings, an Anthropic request with a server tool other than the advisor, the MCP connector, a container upload or a `url` or `file` source, a Responses request with a stored `prompt`, and a count endpoint that answered 404 or 405 keep the estimate. `ai.CountTokens(ai.CountAlways)` counts before every hold; `ai.CountNever` never does.
- **Settle and release.** The tokens the response reports are settled once its body ends or is closed, one line per token type, cached and cache-write input apart, with the response's `model` and `request_id`. A streamed Chat Completions call gets `stream_options.include_usage` when it does not set it. A stream stopped early settles the last usage the provider reported, or the input held and a token per content delta received, marked `estimated`; an answer that reports no usage settles the input held and the most output, marked `estimated`. A `requests` feature settles one a call. One line of each call carries the property `call: true`, which the `llm_calls` meter counts: the hold's first line, always above zero, so a hold that expires counts the call once, and in the settle, which omits lines of zero, the line of that first line's feature, which billing gives the first line and its marker, or else the first line. A call that recorded no tokens is released, not settled. A `call` given with `ai.Properties` is dropped. A provider error or a network failure releases the hold for the SDK's retry. Settles and releases go through the billing client in the background, so `Close` it on shutdown.
- **Retries.** The SDKs retry an attempt that failed, an error the transport returns included, and keep it as their error's cause, so `errors.As` finds the `*ai.RefusedError`. The transport knows a retry by the request's method, URL and body: it keeps the call's transaction id once the failed attempt's release has landed, or takes `{id}-r{n}` while it is on its way, and answers a refusal again on the SDK's retries without asking billing. `ai.TransactionID(id)` names the binding's first call, and its later calls `{id}.2`, `{id}.3`; otherwise each call gets its own.
- **When billing does not answer.** The template's token features are `on_unavailable: deny`, so the call fails with `billing.ErrUnavailable`; with `allow` on every line it goes ahead and its usage is recorded once billing answers, by billing's record-only consume.
- **Options.** `ai.Preset`, and `ai.Features` for your own feature keys, merged over a preset's, such as `Requests: "ai_requests"`, one a call; `ai.KeyPrefix`, the `key_prefix` the catalog template was rendered with, which names the preset's features and the `llm_call` event type as billing rendered them, `acme_llm_input_tokens` for `acme`, while keys given with `ai.Features` are taken as given; a prefix billing's parameter would refuse is an invalid binding; `ai.Properties`, added to every line's usage event, whose `provider` replaces the call's for a gateway; `ai.TransactionID`; `ai.HoldTTL`; `ai.DefaultMaxOutput`; `ai.CountTokens`; `ai.CountMargin`; `ai.Estimate(divisor, allowance)`. A failed settle reaches the billing client's `Config.OnError`.

## Authorize a paid call

`transactions` authorizes a paid call, a transaction, in one request to the authz host (`POST /v1/transactions/authorize`), and its answer is the call's decision: whether the verified caller may do it, the delegated agent's authority and the approval gate included, and the consume of what it costs for the paying Customer, attributed from the token. Every refusal is an error, with the decision attached.

```go
d, err := transactions.New(transactions.Config{}) // PONTIVE_SECRET_KEY: a secret key with the decision role
if err != nil {
	log.Fatal(err)
}
defer d.Close(shutdownCtx) // sends the pending settles and releases

p := resourceserver.PrincipalFrom(r.Context())
dec, err := d.RequireAndConsume(ctx, p, transactions.ConsumeRequest{
	Permission:    "invoice_pay",
	Resource:      transactions.Resource{Type: "invoice", ID: id},
	Feature:       "ai_credits",
	Quantity:      "12",
	TransactionID: r.Header.Get("Idempotency-Key"), // yours, the same on every retry of the call
	Call:          transactions.Call{Name: "POST /v1/invoices/{id}/pay", Arguments: invoice}, // what a replay must repeat
	Approval:      &transactions.Approval{Summary: "Pay invoice INV-0042", Details: invoice},
	Scopes:        []string{"invoices:pay"},
})
if err != nil {
	transactions.WriteError(w, err) // 403, 402, 422, 429 or 503; never the explanation
	return
}
```

- **The refusals.** `*transactions.AuthorizationRefusedError` (`not_permitted`, with the side of a delegation that refused, `delegation_inactive`, `outside_organization`); `*transactions.ApprovalRequiredError`, which embeds `*approval.RequiredError`, so `errors.Is` with `approval.ErrRequired`, `ErrDenied` and the rest; `*transactions.EntitlementRefusedError`, with the limit (`ActorLimitReached()`, `MeteredLimit()`); `transactions.ErrCustomerUnresolved`; `*transactions.UnavailableError` (`ErrAuthorizationUnavailable`, `ErrEntitlementUnavailable`); `transactions.ErrIdempotencyKeyReused` and `transactions.ErrIdempotencyKeyExhausted`, `422`; and `*transactions.InsufficientScopeError` and `transactions.ErrTransactionIDRequired`, with nothing asked. Each writes its own response, `transactions.ErrorResponse(err)` is that response as data, and `transactions.ToolResultText(tool, err)` is the text for an MCP tool error: `The tool "pay_invoice" was not run: the agent does not hold the permission.` A gateway deciding calls for an upstream answers with `transactions.GatewayErrorResponse(err)` and `transactions.GatewayToolResultText(tool, err)`: every refusal alike, but any other call the API would refuse is `400 invalid_request`, `{"error":{"code":"invalid_request","message":"The call could not be decided as sent."}}`, on MCP `The tool "pay_invoice" was not run: it could not be decided as sent.`, the same words whatever the error says, so log the error, and no answer from Pontive, a network failure, a timeout, a 5xx or the key refused, is `503 authorization_unavailable`, where `ErrorResponse` answers both `500`.
- **What the caller can fix.** A `*transactions.CallerError` is a call its caller can fix: its `Message` says what to change, in words written for the caller, and every writer answers it alike, `400 invalid_request` with the message, on MCP `The tool "pay_invoice" was not run: it could not be decided: {Message}.` The SDK returns one for a transaction id that is not 1 to 128 printable ASCII characters, an `idempotency_key` argument named twice, a query or arguments that do not decode, and arguments or approval details RFC 8785 cannot canonicalize, such as a member named twice: `the call's transaction id is invalid; call again with an idempotency_key argument of 1 to 128 printable ASCII characters`. A build function returns one to say what else to change, `&transactions.CallerError{Message: "call again with an invoice_id argument", Err: err}`; `Err` is for the log, and no answer carries an error's own text. Any other `transactions.ErrInvalidRequest`, such as a request without a `Permission`, is the server's own to fix.
- **Scopes first.** A request's `Scopes` are tested against the verified principal before anything is asked: a token without one is 403 `insufficient_scope`, and no approval is spent on a call its scopes refuse. The decision always asks Pontive, never the token's claims, so a revoked delegation stops paying at once.
- **Retries.** The `TransactionID` is the call's; the SDK never makes one up. Authorization is decided again on each retry; the consume replays, so a retry never charges twice. A `429 consume_busy` is retried after its `Retry-After`, up to the context's deadline or `Config.BusyTimeout`.
- **The call and the API.** Every decision sends the `Call` it pays for as `call_digest`, `sha256:` over the RFC 8785 canonical JSON of `{"call": …, "arguments": …}`, and the API the token was verified for as `audience`, so Pontive refuses a token minted for another API too. A tool's call is its name and arguments; a route's is its method and path template, `"POST /v1/invoices/{id}/pay"`, the form OpenAPI and Pontive Tollgate's map use, with its path parameters and query as arguments by default (`transactions.RouteCall`); a server or gateway that matched the route itself names the same call with `transactions.RouteCallFor(method, template, params, rawQuery)`. A replay of a transaction id must be the same call, within 24 hours and at most 3 times: another call is `422 idempotency_key_reused`, a fourth replay or a late one `422 idempotency_key_exhausted`, and the call must not run until it is sent with a new key. `decisions/testdata/call-digest-vectors.json` holds the digest vectors every Pontive SDK shares.
- **Holds.** A call priced after it runs holds its worst case first, then settles what it used or releases the hold when it did not run:

  ```go
  h, err := d.RequireAndHold(ctx, p, transactions.HoldRequest{
  	Permission: "report_generate", Resource: transactions.Resource{Type: "report", ID: id},
  	Lines:         []transactions.Line{{Feature: "llm_output_tokens", Quantity: "4000", EventType: "llm_call", Estimated: true}},
  	TransactionID: requestID,
  })
  // … run the call, then:
  err = h.Settle(transactions.SettleLine{Feature: "llm_output_tokens", Quantity: "1830"}) // or h.Release()
  ```

  `Settle` and `Release` return at once and are sent in the background, retried by the hold's id until billing answers, the hold expires or `Close`'s context ends; a failure reaches `Config.OnError` as a `*transactions.BackgroundError`. A hold-mode decision refused by authorization releases the transaction's hold by transaction id, in case an earlier attempt left one.
- **When billing does not answer.** A decision whose authorization answered but whose billing did not (`503 entitlement_unavailable`) goes ahead only when the feature's `on_unavailable`, as this process last saw it for the same Customer, is `allow`; never seen, or `deny`, is an `*UnavailableError`. A call let through is `Decision.Unavailable`, and its usage is recorded in the background once billing answers, by billing's record-only consume, which records without deciding and is idempotent on its transaction id: in consume mode one under the call's `transaction_id`, for a hold one per settled line above zero under `{transaction_id}:{n}`, `n` the place of the held line a settle gives it, each with the call's `call_digest`. Each is the id a consume or a settle that did land stored its event under, so the usage is never counted twice. A hold's lines all recorded, the hold a lost answer may have left is released by `transaction_id`, so it never expires at its held amounts, which would charge a line settled at zero at its estimate; a line billing refuses leaves the hold to expire instead. `d.PendingLateWrites()` is how many such writes the process holds in memory, for a gauge or a drain: each leaves the count once billing records it or it is given up. The key needs `sys:meter:ingest`, which the `decision` role holds.
- **HTTP.** `d.ConsumeMiddleware(build)` and `d.HoldMiddleware(build)` hold a route, behind `RequireBearer`, to one paid call built from the request; the handler reads `transactions.DecisionFrom(ctx)` or `transactions.HoldFrom(ctx)`. An error from build is `400 invalid_request`, saying a `*transactions.CallerError`'s message, or else `The call could not be decided as sent.`, and is logged. A `Call` the build leaves unnamed is the `http.ServeMux` pattern the request matched, its method and path template, with the path parameters and query; a route served by another router sets `Call.Name` in the build. A hold the handler left open is released when it failed (a status of 400 or more, or a panic) and settled at its held lines otherwise.
- **MCP.** `mcpsdk.ToolDecisions(d, map[string]mcpsdk.ToolDecision{…})` decides each call of a paid tool before it runs, with the tool's name and arguments as its call. The transaction id is the map's; else the call's `idempotency_key` argument, when it is a string, so declare one in a paid tool's input schema; else `{h}:{id}`, `h` the first 32 lowercase hex characters of the SHA-256 of the `Mcp-Session-Id` and `id` the call's JSON-RPC id, a string's value or a number as sent, `transactions.SessionTransactionID(sessionID, requestID)`. The session id is hashed whatever its length, since MCP bounds none and a transaction id holds at most 128 characters: agentgateway's run to 228. A stateless server has no session id, so there a call with neither is a tool error asking for an `idempotency_key`, and one that is not 1 to 128 printable ASCII characters a tool error asking for one that is. A key billing will not replay is a tool error saying the call was not run and needs a new key. An error from the map's builder is a tool error in the same words whatever it says, unless it is a `*transactions.CallerError`, whose message the tool error carries. While a person must approve, a client that declared URL-mode elicitation is asked to open the approval page, as `ToolScopes` asks for its gate, and the call is decided again with the same transaction id once it answers: during the call on MCP 2025-11-25 and earlier, by an input-required result and its retry on 2026-07-28. Any other refusal, or an approval a client cannot be asked for, is a tool error naming the reason or the approval page.

The key's `decision` role holds `sys:authz:check`, `sys:billing:check`, `sys:meter:ingest` and `instance:read`, so the billing client can share it. The package answers [pontkit's shared vectors](transactions/testdata/decision-vectors.json), the same requests, answers, errors and tool error texts in every Pontive server SDK.

## Manage your instance

```go
client, err := management.New(management.Config{}) // PONTIVE_SECRET_KEY from the environment
if err != nil {
	log.Fatal(err)
}

user, err := client.Users.Create(ctx, &management.CreateUserRequest{
	Email: "ada@example.com",
	Name:  management.Ptr("Ada Lovelace"),
})
org, err := client.Organizations.Create(ctx, &management.CreateOrganizationRequest{
	Name:   "Analytical Engines",
	Owners: []string{user.ID},
})

// Every List that pages has an All twin that iterates across pages.
for u, err := range client.Users.All(ctx, &management.ListUsersParams{Search: "ada"}) {
	if err != nil {
		return err
	}
	fmt.Println(u.ID, u.Email)
}
```

- **Credentials.** `Credential` is a `pontive.SecretKey` (the instance's `pontive_sk_…` key, which names its instance and region), a `pontive.TokenFunc`, or `pontive.ClientCredentials` (a service account's, exchanged at `Issuer` and cached). The region picks `https://api.{region}.pontive.com` and the `authz.` and `ingest.` hosts beside it; `ManagementURL` overrides it.
- **Shape.** Services and methods follow the API's namespaces and operation ids: `client.Users.ListSessions`, `client.Billing.Invoices.GetPDF`, `client.Authn.PasswordPolicy.Update`. Optional body fields are pointers (`management.Ptr`); query and header parameters are a `…Params` struct whose zero values are left out.
- **Retries.** A 429, a 5xx or a network failure is retried twice with backoff, honouring `Retry-After`, when the call is safe to repeat: any method but `POST`, or a `POST` that takes an idempotency key, which the client sets for you (`management.WithIdempotencyKey` to choose it).
- **Errors.** A refusal is an `*management.APIError` with the API's `Code`, `Message`, `Details` and `RequestID`; `errors.Is(err, management.ErrNotFound)` and the other sentinels match by status. Actor limits' refusals match their own beside their status's: `ErrActorLimitConflict`, `ErrActorLimitQuotaReached` and `ErrActorLimitFromPlan` (409), `ErrActorLimitNotAllowed` and `ErrActorLimitNotEditable` (403), `ErrActorLimitTargetInvalid` and `ErrActorLimitMeasureUnsupported` (422). So do `ErrInstalledAgentLimitReached` (409), the catalog templates' `ErrTemplateNotFound` (404) and `ErrTemplateParametersInvalid` (422), and the catalog import's `ErrEffectiveAtBeforeRates` (422).
- **Null.** An optional request field is a pointer, set with `management.Ptr`, and nil leaves it out. Only a field where null clears something, an update's field the API resets when it is null, is a `management.Nullable[T]`, because it has three states a pointer cannot tell apart: its zero value leaves the field out, so the API keeps what it has, `management.Null[T]()` sends null, which clears it, and `management.Value(v)` sends `v`, as in `&management.UpdateAgentRequest{JWKSURI: management.Null[string]()}` or `&management.UpdateActorLimitRequest{WarnAt: management.Value([]int64{50, 80})}`. An answer's field that may be null is a pointer, nil when null, such as an actor limit's `Used`.
- **Lists in requests.** A nil slice or map is left out; an empty one is sent as `[]` or `{}`, which clears a list the API replaces whole, such as an agent's `Metadata`.
- **Headers and the raw body.** `management.OnResponse(func(*http.Response))` reads a response header, such as the `ETag` an `If-Match` update needs, or the body as the API sent it, a field the call's type does not declare included. Every `OnResponse` given to a call is called, in order, each reading the body from its start.
- **Billing** is typed like the rest: `client.Billing.Customers.Create(ctx, &management.CreateCustomerRequest{Name: management.Ptr("Acme")})` returns a `*management.Customer`, and `client.Billing.Usage.CreateEvents` takes `[]management.SentUsageEventInput`.
The client is generated from the management API's OpenAPI documents; `zz_generated_*.go` is not edited by hand.

### Catalog templates

Billing renders ready-made catalogs, such as `ai_credits_starter`: prepaid AI credits over token meters, priced per model from the providers' list prices, with a free plan, a per-seat plan and an agents add-on, which `billing/ai` meters LLM calls against. Import one by reference: name the template and your parameters, and billing renders it and imports what it rendered, so the document never passes through your code. `management.TemplateImportRequest` is that import with mode `create_only`, which adds what your catalog lacks and never changes what it has:

```go
for t, err := range client.Billing.Catalog.Templates.All(ctx, nil) {
	// t.Key, t.Version, t.Versions, t.Parameters: each one's Key, Type, Required, DefaultValue, Min, Max, Values
}

req := management.TemplateImportRequest(management.TemplateAICreditsStarter, map[string]any{
	"currency": "EUR", "key_prefix": "ai", "markup": "0.25", // the rest at their defaults
})
plan, err := client.Billing.Catalog.Import(ctx, req) // a dry run of the latest version
// plan.Created, plan.Conflicts: an object the catalog has already, with a difference
// plan.Template: the version billing rendered, and every parameter with its default resolved
req.Template.Version = management.Ptr(plan.Template.Version) // apply what the dry run planned
req.DryRun = management.Ptr(false)
_, err = client.Billing.Catalog.Import(ctx, req)
```

Billing records every applied import of a template. To update to a newer version, apply it with the parameters of the newest import under your key prefix, so your markup and credit price stay yours: defaults in their place would reprice every model.

```go
var previous *management.CatalogTemplateImport
for rec, err := range client.Billing.Catalog.Templates.AllImports(ctx, management.TemplateAICreditsStarter, nil) {
	if err != nil {
		return err
	}
	if rec.KeyPrefix != nil && *rec.KeyPrefix == "ai" { // newest first
		previous = &rec
		break
	}
}
req := management.TemplateImportRequest(previous.Key, previous.Parameters)
req.Mode = management.Ptr(management.ImportModeApply)
plan, err := client.Billing.Catalog.Import(ctx, req) // plan.Changed: the rates the newer version changes
req.Template.Version = management.Ptr(plan.Template.Version)
req.DryRun = management.Ptr(false)
_, err = client.Billing.Catalog.Import(ctx, req)
```

- **Versions.** `req.Template.Version` names one of `t.Versions`, `YYYY-MM`; unset is the latest, which only a dry run or a `create_only` import may take: an apply that is not a dry run names its version, so what the dry run planned is what applies, whatever billing release comes between. A released version is never removed or changed, and `Templates.GetVersion(ctx, key, version)` reads an older one's parameters. Applying an older version is no rollback: it only appends its prices from `EffectiveAt`, and models a newer version added stay.
- **Parameters.** A decimal is given as a string, a list as `[]string`, and one left out takes its default. An unknown template or version matches `management.ErrTemplateNotFound`; a parameter out of range `management.ErrTemplateParametersInvalid`, with one `Details` entry per parameter, its `Field` `template.parameters.<key>`.
- **`EffectiveAt`** is when changed rates start, now when unset. One that would leave a rate series unpriced, for a template any before the first of its version's month on a rate card priced earlier, matches `management.ErrEffectiveAtBeforeRates`, a 422, on a dry run too. A future one schedules the change: until then a model new in the version is priced at the rate card's default rate.
- **The record.** `Templates.ListImports` and `AllImports` answer each applied import, newest first: its `Version`, `Parameters`, `KeyPrefix`, `Mode`, `Source`, `EffectiveAt`, `CreatedAt` and `Actor`. A dry run is never recorded.
- **Preview.** `Templates.Preview` still answers the document, headed by the template's key, version and parameters, to read or edit; `rendered.ImportRequest()` imports it `create_only` as a document. It has no catalog rules, which stay yours.
- **The key.** Listing, reading and rendering need `sys:billing:read` and write nothing; the import needs `sys:billing:manage`. [`examples/templates`](examples/templates) does it from the command line, `-update` included.

### Agents pricing and installed-agent limits

A subscription in quantity mode `agents` is priced per agent installed in the organization: its quantity follows the distinct agents its filter counts, on the organization and its resources.

```go
_, err := client.Billing.Packages.Create(ctx, &management.CreatePackageRequest{
	Key: management.Ptr("team"),
	Subscriptions: []management.PackageSubscriptionInput{{
		ProductID: management.Ptr("prod_…"),
		Quantity: &management.CatalogSubscriptionQuantityInput{
			Mode:   management.Ptr(management.QuantityModeAgents),
			Agents: management.InstanceAgents("research", "triage"), // or InstanceAgents(), OrganizationAgents(), AnyAgents()
			Max:    management.Ptr("10"),
		},
	}},
})
```

- **The filter.** `definer` is `instance`, `organization` or `any`; `InstanceAgents(keys...)` counts the instance agents with one of those `Agent.Key`s, and with none every instance agent no keyed filter of the package names. An `agents` subscription is an organization Customer's only, is never given an initial quantity, and refuses a `set_quantity` edit.
- **The cap.** A subscription's `Max` becomes the Customer's `AgentLimits` in `client.Billing.Customers.GetAccess`, which billing writes to the organization as its `billing` installed-agent limits. Your own go in the `manual` source:

```go
_, err = client.Organizations.ReplaceAgentLimits(ctx, "org_…", management.AgentLimitSourceManual, &management.SetAgentLimitsRequest{
	Limits: []management.AgentLimitInput{
		{Agents: &management.OrganizationAgentFilter{Definer: management.AgentDefinerAny}, Limit: 10}, // a Limit of 0 blocks every install
	},
})
limits, err := client.Organizations.GetAgentLimits(ctx, "org_…") // an organization member's agent-read token may read it
for _, l := range limits.AgentLimitEffective {
	fmt.Printf("%d of %d, %d left\n", l.Count, l.Limit, l.Remaining())
}

_, err = client.Organizations.ResumeAgentInstallation(ctx, "org_…", "ain_…")
var apiErr *management.APIError
if errors.As(err, &apiErr) {
	if l := apiErr.InstalledAgentLimitReached(); l != nil { // errors.Is(err, management.ErrInstalledAgentLimitReached)
		// l.Agents.Definer, l.Agents.Keys, l.Limit
	}
}
```

- **What is refused.** An install, an organization agent's creation or a resume that would pass a limit of either source is `409 installed_agent_limit_reached`, and its details name the limit's filter and limit. Lowering a limit removes no installation. `DeleteAgentLimits` removes one source's; while billing is on, only billing writes the `billing` source.

### The platform API

Package `platform` calls `api.pontive.com`: your workspace, its projects, instances, members, invitations, domains and webhooks, and each instance's secret keys. It takes a **workspace secret key** (`pontive_wsk_…`, for CI, Terraform and provisioning) or a **personal access token** (`pontive_pat_…`, for your own scripts), from `Credential` or `PONTIVE_WORKSPACE_KEY` / `PONTIVE_ACCESS_TOKEN`. Either reaches one workspace, with its role there.

```go
client, err := platform.New(platform.Config{})
instance, err := client.Instances.Create(ctx, &platform.CreateInstanceRequest{ProjectID: "proj_…", Environment: "sandbox", Name: platform.Ptr("preview-42")})
key, err := client.Instances.CreateSecretKey(ctx, instance.ID, &platform.CreateSecretKeyRequest{Name: platform.Ptr("ci"), Role: platform.Ptr("developer")})
```

`Config.URL` / `PONTIVE_PLATFORM_URL` points it at another installation.

**Upgrading a project to b2b.** A `b2c` project is upgraded to `b2b` once, never back, by a workspace owner or admin. `PreviewUpgrade` returns the new charges in figures and a token valid 15 minutes; show them, then `Upgrade` with that token. A refusal is a 409 with its own sentinel:

```go
preview, err := client.Projects.PreviewUpgrade(ctx, "proj_…")
// preview.Charges: B2bProject a month, B2bProjectProrated for the rest of the
// billing period to B2bProjectProratedUntil, B2bProjectRecurring each period after.
project, err := client.Projects.Upgrade(ctx, "proj_…", &platform.UpgradeProjectRequest{Token: platform.Ptr(preview.Token)})
switch {
case errors.Is(err, platform.ErrPreviewStale): // the figures moved or the token expired: preview again
case errors.Is(err, platform.ErrOrganizationLimitExceeded): // an instance is over the plan's organization cap: change plan first
case errors.Is(err, platform.ErrTenancyModeB2B): // already b2b
}
```

## Examples

[`examples/`](examples) is a separate module (so chi and the provider SDKs never reach your `go.sum`):

- [`examples/api`](examples/api): an API on `net/http`.
- [`examples/api-chi`](examples/api-chi): the same API on chi, with a test against a local mock issuer.
- [`examples/mcp`](examples/mcp): an MCP server on the official MCP Go SDK, with per-tool scopes, the approval gate and a test.
- [`examples/ai`](examples/ai): an API whose OpenAI and Anthropic calls are metered for the caller, with a test running both SDKs against fake providers.
- [`examples/templates`](examples/templates): a command that lists the catalog templates, renders one and imports it with mode `create_only`, with a test.
- [`examples/webapp`](examples/webapp): a web app with sign-in.

## Design notes

- **One JOSE library.** `go-jose` parses JWS with an explicit algorithm allow-list, parses JWK sets and does JWE `dir`/`A256GCM`, which is everything token verification and cookie sealing need. `golang-jwt` + `keyfunc` would be two libraries and still no JWE; hand-rolled JOSE is the class of code that goes wrong quietly; `golang.org/x/oauth2` would bring token caching that fights the single-flight refresh.
- **Keys.** Cached ten minutes per issuer; a `kid` the cache lacks refetches at most every 30 seconds, so a key rotation is picked up at once and junk `kid`s cannot hammer the issuer. When a refetch fails, the last good keys keep verifying.
- **No package state.** Caches live on the object a constructor returns. Every call that does I/O takes a `context.Context`; a fetch or refresh shared by several requests is not cancelled by the one that started it. The default HTTP client has a 10-second timeout.
- **`Config` structs**, not functional options, so the options read like `@pontive/server`'s and the docs read the same across languages.

## Scope

Everything `@pontive/server` does on a server, the management API client included, except keyless provisioning from inside a dev server (use `npx pontive@latest init`) and the React provider's props.

## License

MIT
