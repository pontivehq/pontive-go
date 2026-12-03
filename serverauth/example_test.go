package serverauth_test

import (
	"fmt"
	"log"
	"net/http"

	"github.com/pontivehq/pontive-go/serverauth"
)

// Sign users in to a web app. Issuer, ClientID, ClientSecret and SessionSecret
// come from PONTIVE_ISSUER, PONTIVE_CLIENT_ID, PONTIVE_CLIENT_SECRET and
// PONTIVE_SESSION_SECRET.
func Example() {
	auth, err := serverauth.New(serverauth.Config{BaseURL: "https://app.acme.com"})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if s := serverauth.SessionFrom(r.Context()); s != nil {
			fmt.Fprintf(w, `Hello %s. <a href="%s">Sign out</a>`, s.User.Name, auth.LogoutPath())
			return
		}
		fmt.Fprintf(w, `<a href="%s">Sign in</a>`, auth.LoginPath("/"))
	})
	mux.Handle("GET /dashboard", auth.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := serverauth.SessionFrom(r.Context())
		// Call an API as the user.
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, "https://api.acme.com/files", nil)
		req.Header.Set("Authorization", "Bearer "+s.AccessToken)
		_ = req
	})))

	// Middleware serves /api/auth/login, /callback, /logout and
	// /switch-organization, and refreshes the session ahead of everything else.
	log.Fatal(http.ListenAndServe(":3000", auth.Middleware(mux)))
}

// A B2B session acts in one organization; move it with the
// switch-organization route.
func ExampleAuth_SwitchOrganizationPath() {
	auth, _ := serverauth.New(serverauth.Config{
		Issuer:        "https://acme.auth.us.pontive.app",
		ClientID:      "app_123",
		ClientSecret:  "example-only",
		SessionSecret: "an-example-session-secret-of-32-chars",
	})
	fmt.Println(auth.SwitchOrganizationPath("org_42", "/settings"))
	// Output: /api/auth/switch-organization?organization_id=org_42&returnTo=%2Fsettings
}
