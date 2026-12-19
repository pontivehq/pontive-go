package providertoken_test

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"

	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/providertoken"
)

// An agent acting for a user reads their Google Calendar: it proves the
// delegation with its own delegated token and is released the user's Google
// token, within the admin's ceiling and the user's grant.
func ExampleClient_Get() {
	tokens, err := providertoken.New(providertoken.Config{
		Issuer:       "https://acme.auth.us.pontive.app",
		ClientID:     "agt_123",
		ClientSecret: os.Getenv("AGENT_CLIENT_SECRET"),
	})
	if err != nil {
		log.Fatal(err)
	}
	delegatedToken := os.Getenv("DELEGATED_TOKEN")

	token, err := tokens.Get(context.Background(), providertoken.Request{
		SubjectToken: delegatedToken, // or DelegationID: "dlg_…"
		AppID:        "app_456",
		Connection:   "google",
		Scopes:       []string{"https://www.googleapis.com/auth/calendar.readonly"},
		Purpose:      "Read Ann's calendar to prepare tomorrow's meeting",
	})
	var ie *providertoken.InteractionRequiredError
	switch {
	case errors.As(err, &ie):
		// The user must connect the account, connect it again, grant a scope,
		// or have the release approved: send them to the link, then call Get
		// again.
		log.Printf("ask the user to open %s", ie.InteractionURI)
	case errors.Is(err, approval.ErrDenied), errors.Is(err, approval.ErrExpired):
		log.Print("the release was not approved")
	case err != nil:
		log.Print(err)
	default:
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://www.googleapis.com/calendar/v3/calendars/primary/events", nil)
		req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	}
}
