// Command webapp is a web app that signs users in with Pontive on its server:
// a confidential app with a client secret, its session in an encrypted cookie.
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
package main

import (
	"html/template"
	"log"
	"net/http"
	"time"

	"github.com/pontivehq/pontive-go/serverauth"
)

var page = template.Must(template.New("page").Parse(`<!doctype html>
<meta charset="utf-8"><title>Pontive Go example</title>
<body style="font-family:system-ui;max-width:40rem;margin:3rem auto">
{{if .Session}}
  <p>Signed in as <b>{{.Session.User.Name}}</b> ({{.Session.User.Email}}).</p>
  {{with .Session.Organization}}<p>Organization {{.ID}}, roles {{.Roles}}.</p>{{end}}
  <p><a href="/account">Account</a> · <a href="{{.Logout}}">Sign out</a></p>
{{else}}
  {{with .Error}}<p style="color:#b00">Sign-in failed: {{.}}</p>{{end}}
  <p><a href="{{.Login}}">Sign in</a></p>
{{end}}
</body>`))

func main() {
	auth, err := serverauth.New(serverauth.Config{
		BaseURL:    "http://localhost:3000", // the rest from PONTIVE_*
		SignInPath: "/login",                // this app's own page: failed sign-ins land there with ?error=
	})
	if err != nil {
		log.Fatal(err)
	}

	render := func(w http.ResponseWriter, r *http.Request) {
		_ = page.Execute(w, map[string]any{
			"Session": serverauth.SessionFrom(r.Context()),
			"Login":   auth.LoginPath("/"),
			"Logout":  auth.LogoutPath(),
			"Error":   r.URL.Query().Get("error"),
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", render)
	mux.HandleFunc("GET /login", render) // SignInPath
	mux.Handle("GET /account", auth.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := serverauth.SessionFrom(r.Context())
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("user " + s.User.ID + "\naccess token expires " + s.ExpiresAt.String() + "\n"))
	})))

	log.Println("listening on http://localhost:3000")
	// Middleware serves /api/auth/* and refreshes the session ahead of every request.
	srv := &http.Server{Addr: ":3000", Handler: auth.Middleware(mux), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
