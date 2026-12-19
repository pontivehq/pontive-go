// Package billing bills usage to the caller a resource server verified, and
// says who used (pontive-spec 33, SDK; 53): usage events, sent in batches to
// the ingest host, and entitlement checks and consumes on the authz host.
//
//	b, err := billing.New(billing.Config{}) // PONTIVE_SECRET_KEY: a secret key with the decision role
//	if err != nil {
//		log.Fatal(err)
//	}
//	defer b.Close(context.Background()) // sends what is pending
//
//	// In a handler behind resourceserver's middleware:
//	p := resourceserver.PrincipalFrom(r.Context())
//	err = b.Usage.FromToken(p).Track(ctx, billing.Event{
//		TransactionID: requestID, // yours, fixed when the usage happens
//		EventType:     "llm_completion",
//		Properties:    map[string]any{"model": "gpt-5", "input_tokens": 1830},
//	})
//	res, err := b.Entitlements.FromToken(p).Consume(ctx, billing.ConsumeRequest{
//		Feature: "ai_credits", Quantity: "12", TransactionID: requestID,
//	})
//	if err == nil && !res.Allowed {
//		// res.Reason says why; on actor_limit_reached,
//		// res.ActorLimitReached() is the actor limit that refused
//	}
//
// # Who used
//
// FromToken fills each event's, check's and consume's attribution from the
// verified [resourceserver.Principal], never from a raw token, by
// pontive-spec 33's table ([AttributionOf]):
//
//   - a user's token: the user, with the third-party client it was issued
//     to, from its third_party_client claim ([resourceserver.Principal].ThirdPartyClient);
//   - an agent's own token: the agent and its running copy;
//   - a service account's own token: the service account;
//   - a token delegated to an agent: the agent and act's running copy, on
//     behalf of the user;
//   - a call a service account relayed: the user, via the service account,
//     with the third-party client the exchange copied.
//
// Any other token is sent unattributed.
//
// # Who pays
//
// The Customer [TokenOptions].CustomerID names, whatever the token carries.
// Otherwise the token's organization's (org_id): a check and a consume name
// the organization as their subject, and billing finds its Customer inside
// the same call, so they look nothing up (pontive-spec 56 §5.7); a track
// looks it up once with GET /v1/entitlements/customer on the authz host,
// since ingest takes a Customer's id only, and caches it
// ([Config].CustomerTTL). Otherwise [ErrCustomerUnresolved], with nothing
// recorded: a token outside any organization, such as an agent's own, which
// is refused before anything is sent, or an organization with no Customer.
// The SDK never creates Customers.
//
// # Delivery
//
// Track checks the event, queues it and returns. Events are sent in batches
// of up to 500, each waiting at most a second ([Config].BatchSize,
// [Config].FlushInterval). A batch that meets a 429, a 5xx or a network
// failure is retried whole, with the same transaction ids, after the
// answer's Retry-After or a backoff; the ingest host deduplicates them. An
// event the ingest host rejects, such as customer_not_found, and a batch
// that could not be delivered reach [Config].OnError. [Client.Close] sends
// what is pending; call it on shutdown, with a context that bounds the wait:
//
//	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
//	defer stop()
//	// … serve until ctx is done, then:
//	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
//	defer cancel()
//	_ = b.Close(shutdown)
//
// A consume is idempotent on its transaction id, so it is retried the same
// way: a 429 consume_busy, which billing answers while the Customer's
// counters are busy, after its Retry-After. One still busy after the retries
// matches management.ErrConsumeBusy, and its RetryAfter says when to try
// again with the same transaction id.
//
// # Holds
//
// A call priced only after it runs, such as an LLM call, holds its worst
// case first with [TokenEntitlements.Hold], attributed as a consume: every
// line is held, or none, and a refusal is an answer, not an error. Once the
// call has run, [Hold.Settle] records what it used, or [Hold.Release] frees
// the hold of a call that did not run. Both return at once and are sent in
// the background, retried by the hold's id until billing answers, the hold
// expires or Close's context ends; a failure reaches [Config].OnError as a
// *[HoldError]. A hold neither settled nor released expires and charges its
// held amounts. The billing/ai package holds and settles LLM calls this way.
//
// When billing does not answer a hold, each line's feature's
// on_unavailable decides, as this process last saw it in a hold's answer
// for the same payer (pontive-spec 56 §5.8): all allow is an allowed hold
// marked Unavailable, whose settle is recorded once billing answers by
// billing's record-only consume, which records without deciding, one per
// line under the id a settle would give its event, so a hold that did land
// never counts it twice, then the release of that hold by its transaction
// id, so it never expires at its held amounts; otherwise an
// *[UnavailableError].
//
// # Actor limits
//
// A limit on a member, an agent or third-party clients denies with Reason
// actor_limit_reached, never an error. The answer's ActorLimitReached method
// is then the actor limit that refused, the first in the order plan, manual,
// customer: its id, source, target, counts, measure, allowance and Used
// before the request. Otherwise MeteredLimit is the metered feature's limit.
// The vendor's limits are managed with the management client's
// Billing.ActorLimits; its refusals match management.ErrActorLimitConflict
// and the other ErrActorLimit sentinels.
//
// # The key
//
// FromToken sends usage, checks and consumes, and looks up who pays, so its
// secret key holds the decision role: sys:meter:ingest, sys:billing:check,
// sys:authz:check and instance:read (pontive-spec 42), the same key that
// decides a paid call in one request with the transactions package. A key with
// usage_ingest can [Usage.Track] with an explicit CustomerID and nothing
// more.
package billing
