// Package management is a client for Pontive's management API, with its
// authorization (authz.{region}) and usage ingestion (ingest.{region}) hosts.
//
//	client, err := management.New(management.Config{}) // PONTIVE_SECRET_KEY from the environment
//	if err != nil {
//		log.Fatal(err)
//	}
//	user, err := client.Users.Get(ctx, "user_…")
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
// pointers, set with [Ptr], and nil leaves a field out. Only where null
// clears something, an update's field the API resets when it is null such as
// an agent's jwks_uri, is the field a [Nullable]: its zero value leaves the
// field out, so the API keeps what it has, [Null] sends null, which clears
// it, and [Value] sends a value. A list or map is left out when nil; an empty
// one is sent as [] or {}, which clears what the API replaces whole, such as
// an agent's metadata. Query and header parameters are a Params struct whose
// zero values are left out.
//
// An answer's field that may be null is a pointer, nil when null, such as an
// actor limit's Used.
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
// that got no answer is a [*ConnectionError]. Actor limits' refusals match
// their own sentinels beside their status's: [ErrActorLimitConflict],
// [ErrActorLimitQuotaReached], [ErrActorLimitFromPlan],
// [ErrActorLimitNotAllowed], [ErrActorLimitNotEditable],
// [ErrActorLimitTargetInvalid] and [ErrActorLimitMeasureUnsupported]; a
// consume still busy after the retries matches [ErrConsumeBusy], and
// [APIError.RetryAfter] says when to try again. An install past an
// organization's installed-agent limit matches
// [ErrInstalledAgentLimitReached], a catalog template's preview or import
// [ErrTemplateNotFound] or [ErrTemplateParametersInvalid], and a catalog
// import whose effective_at would leave a rate series unpriced
// [ErrEffectiveAtBeforeRates].
//
// # Entitlement decisions
//
// A check or consume that is denied answers Allowed false with a Reason, one
// of the Reason constants, never an error. Its Limit depends on the reason:
// on [ReasonActorLimitReached], ActorLimitReached is the actor limit that
// refused; otherwise MeteredLimit is the metered feature's, or nil.
//
//	res, err := client.Billing.Entitlements.Consume(ctx, &management.ConsumeEntitlementRequest{…})
//	if l := res.ActorLimitReached(); l != nil {
//		// l.ActorLimitID, l.Source, l.Target, l.Used
//	}
//
// # Agents pricing and installed-agent limits
//
// A subscription in quantity mode [QuantityModeAgents] counts the distinct
// agents installed in an organization that its agents filter names:
// [InstanceAgents], with keys for the instance agents with one of them,
// [OrganizationAgents] or [AnyAgents]. A Customer's access answers
// AgentLimits, the max of each such filter, which billing writes to the
// organization as its [AgentLimitSourceBilling] installed-agent limits.
// Organizations.ReplaceAgentLimits, GetAgentLimits and DeleteAgentLimits
// manage them by source; each limit in force comes with its Count, and
// [EffectiveAgentLimit.Remaining] is what it still admits. An install past
// a limit is an [*APIError] whose [APIError.InstalledAgentLimitReached] is
// that limit:
//
//	_, err := client.Organizations.ResumeAgentInstallation(ctx, "org_…", "ain_…")
//	var apiErr *management.APIError
//	if errors.As(err, &apiErr) {
//		if l := apiErr.InstalledAgentLimitReached(); l != nil {
//			// l.Agents.Definer, l.Agents.Keys, l.Limit
//		}
//	}
//
// # Catalog templates
//
// Billing.Catalog.Templates lists the catalog templates billing renders,
// such as [TemplateAICreditsStarter], with their parameters; GetVersion
// reads one version's, an older one's included; ListImports and AllImports
// answer billing's record of a template's applied imports, newest first.
// Billing.Catalog.Import imports a template by reference:
// [TemplateImportRequest] names it and its parameters, with mode
// [ImportModeCreateOnly], which adds what the catalog lacks and never
// changes what it has, and billing renders and imports it, a dry run until
// DryRun is set to false. An apply that is not a dry run names its version,
// the one the dry run's plan echoes:
//
//	req := management.TemplateImportRequest(management.TemplateAICreditsStarter, map[string]any{"currency": "EUR"})
//	plan, err := client.Billing.Catalog.Import(ctx, req)
//	…
//	req.Template.Version = management.Ptr(plan.Template.Version)
//	req.DryRun = management.Ptr(false)
//	_, err = client.Billing.Catalog.Import(ctx, req)
//
// An update to a newer version is mode [ImportModeApply] with the
// parameters of the newest import under its key prefix. Preview renders a
// template into an ordinary catalog document instead, and
// [RenderCatalogTemplateResponse.ImportRequest] imports that document.
//
// [pontive.SecretKey]: https://pkg.go.dev/github.com/pontivehq/pontive-go#SecretKey
// [pontive.TokenFunc]: https://pkg.go.dev/github.com/pontivehq/pontive-go#TokenFunc
// [pontive.ClientCredentials]: https://pkg.go.dev/github.com/pontivehq/pontive-go#ClientCredentials
package management
