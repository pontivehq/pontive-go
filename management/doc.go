// Package management is a client for Pontive's management API, with its
// authorization (authz.{region}) and usage ingestion (ingest.{region}) hosts.
//
//	client, err := management.New(management.Config{}) // PONTIVE_SECRET_KEY from the environment
//	if err != nil {
//		log.Fatal(err)
//	}
//	user, err := client.Users.Get(ctx, "usr_…")
//	for org, err := range client.Organizations.All(ctx, nil) {
//		if err != nil {
//			return err
//		}
//		fmt.Println(org.Name)
//	}
//
// Services follow the API: client.Users, client.Organizations,
// client.Billing.Invoices, client.Authn.PasswordPolicy, …; methods follow its
// operation ids, with the service's noun dropped (ListUserSessions is
// client.Users.ListSessions). Every List method that pages has an All twin
// that iterates over every item, fetching pages as it goes.
//
// # Credentials and hosts
//
// [Config.Credential] is a [pontive.SecretKey] (the instance's pontive_sk_…
// key, which names its instance and its region), a [pontive.TokenFunc], or
// [pontive.ClientCredentials] (a service account's, exchanged at the issuer
// for a management token and reused until a minute before it expires). The
// region picks https://api.{region}.pontive.com and the authz. and ingest.
// hosts beside it; [Config.ManagementURL] overrides it for a proxy.
//
// The platform API (api.pontive.com: workspaces, projects, instances) is not
// in this client.
//
// # Requests
//
// Request bodies are the generated structs; their optional fields are
// pointers, set with [Ptr]. Query and header parameters are a Params struct
// whose zero values are left out. Billing's operations take and return open
// objects (map[string]any), because the API does not type them yet.
//
// A call is retried on a 429, a 5xx or a network failure when it is safe to
// repeat: any method but POST, or a POST that takes an X-Idempotency-Key,
// which the client sets (the same key across retries) unless
// [WithIdempotencyKey] gives one. Retry-After is honoured.
//
// # Errors
//
// A refusal is an [*APIError] with the API's code, message and request id;
// match its kind with errors.Is and [ErrNotFound], [ErrConflict], … A call
// that got no answer is a [*ConnectionError].
//
// [pontive.SecretKey]: https://pkg.go.dev/github.com/pontivehq/pontive-go#SecretKey
// [pontive.TokenFunc]: https://pkg.go.dev/github.com/pontivehq/pontive-go#TokenFunc
// [pontive.ClientCredentials]: https://pkg.go.dev/github.com/pontivehq/pontive-go#ClientCredentials
package management
