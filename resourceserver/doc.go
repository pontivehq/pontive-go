// Package resourceserver protects an API or an MCP server with the access
// tokens a Pontive instance issued for it (pontive-spec 44 §11).
//
// A [ResourceServer] verifies bearer tokens locally against each issuer's
// cached keys (RFC 9068 access tokens: typ at+jwt, iss, aud, exp, nbf, an
// asymmetric signature), answers a missing or failing token with the
// WWW-Authenticate challenge OAuth and MCP clients follow, and serves the
// API's protected resource metadata (RFC 9728). Per request it calls nothing
// but the cached keys.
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
// # Errors
//
// Verify and VerifyToken return a [*BearerError] for every refusal. Use
// errors.Is with [ErrMissingToken], [ErrInvalidToken], [ErrInsufficientScope]
// or [ErrInsufficientPermission] for its kind, and with a cause such as
// [ErrExpired] or [ErrAudience] for why a token was invalid. A failure to
// fetch the issuer's keys is [ErrKeysUnavailable], which is not a refusal.
package resourceserver
