package management_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/management"
)

func Example() {
	ctx := context.Background()
	client, err := management.New(management.Config{
		Credential: pontive.SecretKey("pontive_sk_live_us_…"), // or leave it out: PONTIVE_SECRET_KEY
	})
	if err != nil {
		log.Fatal(err)
	}

	user, err := client.Users.Create(ctx, &management.CreateUserRequest{
		Email: "ada@example.com",
		Name:  management.Ptr("Ada Lovelace"),
	})
	if err != nil {
		log.Fatal(err)
	}

	org, err := client.Organizations.Create(ctx, &management.CreateOrganizationRequest{
		Name:   "Analytical Engines",
		Owners: []string{user.ID},
	})
	if errors.Is(err, management.ErrConflict) {
		log.Fatal("an organization with that slug exists")
	}
	fmt.Println(org.ID)
}

func ExampleUsersService_All() {
	ctx := context.Background()
	client, _ := management.New(management.Config{})

	for user, err := range client.Users.All(ctx, &management.ListUsersParams{Search: "ada"}) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(user.ID, user.Email)
	}
}

// An update that must not overwrite someone else's: read the ETag, send it as If-Match.
func ExampleOnResponse() {
	ctx := context.Background()
	client, _ := management.New(management.Config{})

	var etag string
	policy, err := client.Authn.PasswordPolicy.Get(ctx, management.OnResponse(func(r *http.Response) {
		etag = r.Header.Get("ETag")
	}))
	if err != nil {
		log.Fatal(err)
	}
	_, err = client.Authn.PasswordPolicy.Update(ctx,
		&management.UpdatePasswordPolicyRequest{MinLength: management.Ptr(policy.MinLength + 2)},
		&management.UpdatePasswordPolicyParams{IfMatch: etag},
	)
	if errors.Is(err, management.ErrPreconditionFailed) {
		log.Println("the policy changed since it was read")
	}
}
