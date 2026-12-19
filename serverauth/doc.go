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
//	// Serves /api/auth/login, /callback, /logout and /switch-organization,
//	// and refreshes ahead of everything else.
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
// # Environment
//
// Issuer, ClientID, ClientSecret and SessionSecret fall back to
// PONTIVE_ISSUER, PONTIVE_CLIENT_ID, PONTIVE_CLIENT_SECRET and
// PONTIVE_SESSION_SECRET. `npx pontive@latest init` creates a development
// instance and writes them to .env.local; load that file into the
// environment before starting the server.
package serverauth
