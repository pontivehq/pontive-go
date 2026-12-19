// Command webapp is a web app that signs users in with Pontive on its server:
// a confidential app with a client secret, its session in an encrypted cookie,
// and the sign-in and sign-up widgets on its own pages (embedded sign-in,
// pontive-spec 52).
//
//	export PONTIVE_ISSUER=https://acme-x7k2p9qa-dev.auth.us.pontive.dev
//	export PONTIVE_CLIENT_ID=app_…
//	export PONTIVE_CLIENT_SECRET=…        # a web app's secret
//	export PONTIVE_SESSION_SECRET=$(openssl rand -base64 32)
//	go run ./webapp
//
// `npx pontive@latest init` creates a development instance and writes these to
// .env.local (load it with `set -a; . ./.env.local; set +a`). Register
// http://localhost:3000/api/auth/callback as a redirect URI and
// http://localhost:3000/ as a post-logout redirect URI on the app.
//
// /login and /signup render the widgets. They reach the auth server through
// /api/auth/v1/frontend/…, which Middleware forwards, and a completed sign-in
// comes back to /api/auth/callback with a code the server redeems: no token
// reaches the page. To sign in on the hosted page instead, link to
// auth.LoginPath(returnTo).
package main

import (
	"html/template"
	"log"
	"net/http"
	"time"

	"github.com/pontivehq/pontive-go/serverauth"
)

var home = template.Must(template.New("home").Parse(`<!doctype html>
<meta charset="utf-8"><title>Pontive Go example</title>
<body style="font-family:system-ui;max-width:40rem;margin:3rem auto">
{{if .Session}}
  <p>Signed in as <b>{{.Session.User.Name}}</b> ({{.Session.User.Email}}).</p>
  {{with .Session.Organization}}<p>Organization {{.ID}}, roles {{.Roles}}.</p>{{end}}
  <p><a href="/account">Account</a> · <a href="{{.Logout}}">Sign out</a></p>
{{else}}
  <p><a href="/login">Sign in</a> · <a href="/signup">Sign up</a></p>
{{end}}
</body>`))

// widgetPage is a page with one of the widgets. The provider takes the
// server's props as properties, with the browser SDK, which in server mode
// holds no session: it only runs the flow. Both scripts are pinned; the
// widgets' own release is the one the auth server names.
var widgetPage = template.Must(template.New("widget").Parse(`<!doctype html>
<meta charset="utf-8"><title>Pontive Go example</title>
<body style="font-family:system-ui;max-width:28rem;margin:3rem auto">
{{with .Error}}<p style="color:#b00">Sign-in failed: {{.}}</p>{{end}}
<pont-provider id="pontive">
  {{if eq .Widget "signup"}}<pont-signup></pont-signup>{{else}}<pont-signin></pont-signin>{{end}}
</pont-provider>
<script type="module">
  import { loadWebComponents } from "https://cdn.jsdelivr.net/npm/@pontive/pontkit-loader@1.33.37/+esm";
  import { Auth } from "https://cdn.jsdelivr.net/npm/@pontive/oidc-client@1.17.5/+esm";

  const props = {{.Provider}};
  await loadWebComponents({ domain: props.domain });
  Object.assign(document.getElementById("pontive"), props, { sdk: Auth });
</script>
</body>`))

func main() {
	auth, err := serverauth.New(serverauth.Config{
		BaseURL:    "http://localhost:3000", // the rest from PONTIVE_*
		SignInPath: "/login",                // the sign-in widget's page: failed sign-ins land there with ?error=
		SignUpPath: "/signup",               // the sign-up widget's page
	})
	if err != nil {
		log.Fatal(err)
	}

	widget := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if serverauth.SessionFrom(r.Context()) != nil {
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
			_ = widgetPage.Execute(w, map[string]any{
				"Widget":   name,
				"Provider": auth.ProviderProps(),
				"Error":    r.URL.Query().Get("error"),
			})
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		_ = home.Execute(w, map[string]any{
			"Session": serverauth.SessionFrom(r.Context()),
			"Logout":  auth.LogoutPath(),
		})
	})
	mux.HandleFunc("GET /login", widget("signin"))
	mux.HandleFunc("GET /signup", widget("signup"))
	mux.Handle("GET /account", auth.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := serverauth.SessionFrom(r.Context())
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("user " + s.User.ID + "\naccess token expires " + s.ExpiresAt.String() + "\n"))
	})))

	log.Println("listening on http://localhost:3000")
	// Middleware serves /api/auth/* (the frontend API among it) and refreshes
	// the session ahead of every request.
	srv := &http.Server{Addr: ":3000", Handler: auth.Middleware(mux), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
