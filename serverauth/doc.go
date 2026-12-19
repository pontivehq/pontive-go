// Package serverauth is server-side sessions for web apps that sign users in
// with Pontive.
//
// [New] gives a server what it needs: the routes for signing in and out, a
// [Auth.Middleware] that keeps the session's access token current without
// ever spending a refresh token twice, and a read-only [Auth.GetSession].
//
//	auth, err := serverauth.New(serverauth.Config{
//		BaseURL: "https://app.acme.com", // the rest from PONTIVE_ISSUER, PONTIVE_CLIENT_ID, …
//	})
//	if err != nil {
//		log.Fatal(err)
//	}
//
//	mux := http.NewServeMux()
//	mux.Handle("GET /dashboard", auth.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
//		s := serverauth.SessionFrom(r.Context())
//		fmt.Fprintf(w, "hello %s", s.User.Email)
//	})))
//	// Serves /api/auth/login, /callback, /logout, /switch-organization and
//	// the widgets' /api/auth/v1/frontend/…, and refreshes ahead of everything
//	// else.
//	log.Fatal(http.ListenAndServe(":3000", auth.Middleware(mux)))
//
// Register https://<your origin>/api/auth/callback as a redirect URI and
// https://<your origin>/login as a post-logout redirect URI on the app.
//
// /api/auth/login passes organization_id, login_hint and invite_token from its
// query on to the authorization request. It can be the app's Sign-in URL
// (initiate_login_uri): an invitation's link lands the invitee there with
// invite_token, and the sign-in page's flow accepts the invitation as they
// sign in or sign up.
//
// # Modes
//
// With a ClientSecret (a confidential app, web), the SDK signs users in with
// the authorization code flow and PKCE, keeps both tokens in an HttpOnly
// cookie encrypted with SessionSecret (JWE dir+A256GCM, @pontive/server's
// format), and refreshes in middleware: concurrent requests share one refresh,
// and a request still holding the old cookie a moment later gets the same
// result rather than spending the old token again.
//
// Without one (a public app, spa or native, on the browser SDK), the browser
// signs in and refreshes; the server reads the access token cookie the
// auth server keeps current through the auth proxy, and sends a lapsed page
// navigation through the auth server's session handshake.
//
// # Embedded sign-in
//
// With a ClientSecret, the sign-in and sign-up widgets can run on the app's
// own pages (pontive-spec 52). Render the page's <pont-provider> from
// [Auth.ProviderProps], which puts the widgets in server mode with BasePath as
// their domain:
//
//	<pont-provider app-id="{{.AppID}}" domain="{{.Domain}}" mode="{{.Mode}}" issuer="{{.Issuer}}"
//		signin-url="{{.SignInURL}}" signup-url="{{.SignUpURL}}" scope="{{.Scope}}">
//		<pont-signin></pont-signin>
//	</pont-provider>
//
// The widgets call the frontend API through /api/auth/v1/frontend/…, which
// Middleware forwards to the issuer, so the app runs no auth proxy and the
// flow's cookie is first-party. A flow's start, the one call the SDK answers
// itself, is accepted only from a page on the app's origin and is bound to an
// authorization request the server pushes with the client secret
// (/oauth2/par); the completed flow sends the browser to /api/auth/callback
// with a code, which the server redeems as after the hosted page. No token
// reaches the page. A failed embedded sign-in lands on SignInPath with
// ?error=, where the widget says what went wrong. Signing out a session signed
// in this way revokes its refresh token; the end-session endpoint is not
// visited.
//
// The forwarder vouches for the user's address to the auth server with the
// app's credentials, so its brute-force protection, audit log and sessions
// see the user rather than this server. Set ProxyHops (or PONTIVE_PROXY_HOPS)
// to the number of proxies in front of the server, each appending to
// X-Forwarded-For: 1, the default, behind one load balancer; 2 behind a CDN
// and a load balancer.
//
// # Environment
//
// Issuer, ClientID, ClientSecret, SessionSecret and ProxyHops fall back to
// PONTIVE_ISSUER, PONTIVE_CLIENT_ID, PONTIVE_CLIENT_SECRET,
// PONTIVE_SESSION_SECRET and PONTIVE_PROXY_HOPS. `npx pontive@latest init` creates a development
// instance and writes them to .env.local; load that file into the
// environment before starting the server.
package serverauth
