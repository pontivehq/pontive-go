package billing

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/pontivehq/pontive-go/internal/testissuer"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// sharedVectors is pontive-spec 33-metering.md, API Surface, SDK, Shared
// vectors, copied as it stands: every Pontive SDK's usage and entitlements
// FromToken map these verified tokens alike, and management-api's FromToken
// agrees with them case for case. Do not edit it here; copy the spec's again.
const sharedVectors = `{
  "vectors": [
    {
      "name": "a user's token from a first-party app is the user, billed to its organization",
      "row": 1,
      "claims": {"sub": "user_alice", "client_id": "app_web", "org_id": "org_acme"},
      "options": {},
      "attribution": {"actor": {"type": "user", "id": "user_alice"}, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "org"
    },
    {
      "name": "a user's token with no organization, a b2c user's while it is suspended, bills the Customer the caller names",
      "row": 1,
      "claims": {"sub": "user_bob", "client_id": "app_web"},
      "options": {"customer_id": "cus_globex"},
      "attribution": {"actor": {"type": "user", "id": "user_bob"}, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "option"
    },
    {
      "name": "a user's token from a third-party client names the client's app_ id, never its CIMD URL",
      "row": 2,
      "claims": {"sub": "user_alice", "client_id": "https://client.example.com/oauth/metadata.json", "org_id": "org_acme", "third_party_client": {"id": "app_mcpclient", "origin": "cimd"}},
      "options": {},
      "attribution": {"actor": {"type": "user", "id": "user_alice"}, "on_behalf_of": null, "third_party_client_id": "app_mcpclient", "via": null},
      "customer": "org"
    },
    {
      "name": "a b2b third-party token the client profile keeps out of organizations is unresolved",
      "row": 2,
      "claims": {"sub": "user_alice", "client_id": "app_dcrclient", "third_party_client": {"id": "app_dcrclient", "origin": "dcr"}},
      "options": {},
      "attribution": {"actor": {"type": "user", "id": "user_alice"}, "on_behalf_of": null, "third_party_client_id": "app_dcrclient", "via": null},
      "customer": "unresolved"
    },
    {
      "name": "an agent's own token is the agent and its running copy; outside any organization it bills the Customer the caller names",
      "row": 3,
      "claims": {"sub": "agt_research", "client_id": "agt_research", "agent_instance": "pod-7f3"},
      "options": {"customer_id": "cus_globex"},
      "attribution": {"actor": {"type": "agent", "id": "agt_research", "instance": "pod-7f3"}, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "option"
    },
    {
      "name": "an agent's own token with no running copy names no instance; in an organization it bills the organization",
      "row": 3,
      "claims": {"sub": "agt_research", "client_id": "agt_research", "org_id": "org_acme"},
      "options": {},
      "attribution": {"actor": {"type": "agent", "id": "agt_research"}, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "org"
    },
    {
      "name": "an explicit customerId wins over the token's organization; the attribution still comes from the token",
      "row": 1,
      "claims": {"sub": "user_alice", "client_id": "app_web", "org_id": "org_acme"},
      "options": {"customer_id": "cus_globex"},
      "attribution": {"actor": {"type": "user", "id": "user_alice"}, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "option"
    },
    {
      "name": "a token delegated to an agent is the agent with act's running copy, never a top-level one, on behalf of the user",
      "row": 4,
      "claims": {"sub": "user_alice", "client_id": "agt_research", "org_id": "org_acme", "agent_instance": "ignored", "act": {"sub": "agt_research", "agent_instance": "pod-7f3"}},
      "options": {},
      "attribution": {"actor": {"type": "agent", "id": "agt_research", "instance": "pod-7f3"}, "on_behalf_of": {"type": "user", "id": "user_alice"}, "third_party_client_id": null, "via": null},
      "customer": "org"
    },
    {
      "name": "a token delegated to an agent names no third-party client, even when it carries the claim",
      "row": 4,
      "claims": {"sub": "user_alice", "client_id": "agt_research", "org_id": "org_acme", "third_party_client": {"id": "app_mcpclient", "origin": "cimd"}, "act": {"sub": "agt_research"}},
      "options": {},
      "attribution": {"actor": {"type": "agent", "id": "agt_research"}, "on_behalf_of": {"type": "user", "id": "user_alice"}, "third_party_client_id": null, "via": null},
      "customer": "org"
    },
    {
      "name": "a call a service account relayed is the user via the service account, through the third-party client the exchange copied",
      "row": 5,
      "claims": {"sub": "user_alice", "client_id": "sa_backend", "org_id": "org_acme", "act": {"sub": "sa_backend"}, "third_party_client": {"id": "app_mcpclient", "origin": "cimd"}},
      "options": {},
      "attribution": {"actor": {"type": "user", "id": "user_alice"}, "on_behalf_of": null, "third_party_client_id": "app_mcpclient", "via": {"type": "service_account", "id": "sa_backend"}},
      "customer": "org"
    },
    {
      "name": "a relayed call from a first-party app names no client; with no organization it is unresolved",
      "row": 5,
      "claims": {"sub": "user_alice", "client_id": "sa_backend", "act": {"sub": "sa_backend"}},
      "options": {},
      "attribution": {"actor": {"type": "user", "id": "user_alice"}, "on_behalf_of": null, "third_party_client_id": null, "via": {"type": "service_account", "id": "sa_backend"}},
      "customer": "unresolved"
    },
    {
      "name": "a service account's own token is the service account; with no organization and no customerId it is unresolved",
      "row": 6,
      "claims": {"sub": "sa_backend", "client_id": "sa_backend"},
      "options": {},
      "attribution": {"actor": {"type": "service_account", "id": "sa_backend"}, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "unresolved"
    },
    {
      "name": "a subject the table does not know is sent unattributed",
      "row": null,
      "claims": {"sub": "usr_legacy", "client_id": "app_web", "org_id": "org_acme"},
      "options": {},
      "attribution": {"actor": null, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "org"
    },
    {
      "name": "an actor the table does not know is sent unattributed",
      "row": null,
      "claims": {"sub": "user_alice", "client_id": "app_x", "org_id": "org_acme", "act": {"sub": "app_x"}},
      "options": {},
      "attribution": {"actor": null, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "org"
    }
  ]
}
`

const vectorResource = "https://api.acme.com"

// vector is one shared vector.
type vector struct {
	Name    string         `json:"name"`
	Row     *int           `json:"row"`
	Claims  map[string]any `json:"claims"`
	Options struct {
		CustomerID string `json:"customer_id"`
	} `json:"options"`
	Attribution map[string]any `json:"attribution"`
	Customer    string         `json:"customer"`
}

func readVectors(t *testing.T) []vector {
	t.Helper()
	var doc struct {
		Vectors []vector `json:"vectors"`
	}
	dec := json.NewDecoder(strings.NewReader(sharedVectors))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("the shared vectors: %v", err)
	}
	if len(doc.Vectors) != 14 {
		t.Fatalf("the shared vectors: %d, want 14", len(doc.Vectors))
	}
	return doc.Vectors
}

// TestSharedVectors runs every vector through the resource server's
// middleware, then Usage.FromToken's Track and Entitlements.FromToken's Check
// and Consume, and holds what each sends to the vector: its attribution, and
// the Customer that pays, the organization's, the caller's option, or
// customer_unresolved with nothing sent. The organization's Customer is the
// lookup's for a track, since ingest takes a customer_id only, and the
// organization as the subject for a check and a consume, which billing
// resolves in the same call (pontive-spec 56 §5.7).
func TestSharedVectors(t *testing.T) {
	is := testissuer.New(t)
	rs, err := resourceserver.New(resourceserver.Config{Issuers: []string{is.URL}, Resource: vectorResource, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}

	for _, v := range readVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			p := vectorPrincipal(t, is, rs, v)

			// The mapping alone, whoever pays.
			if got := attributionOf(t, AttributionOf(p)); !reflect.DeepEqual(got, v.Attribution) {
				t.Fatalf("AttributionOf = %v, want %v", got, v.Attribution)
			}

			orgID, _ := v.Claims["org_id"].(string)
			f := newFakeAPI(map[string]string{"org_acme": "cus_acme"})
			b := newTestClient(t, f, Config{})
			opts := TokenOptions{CustomerID: v.Options.CustomerID}
			ctx := context.Background()

			trackErr := b.Usage.FromToken(p, opts).Track(ctx, Event{TransactionID: "txn_track", EventType: "llm_completion"})
			_, checkErr := b.Entitlements.FromToken(p, opts).Check(ctx, CheckRequest{Feature: "ai_credits"})
			_, consumeErr := b.Entitlements.FromToken(p, opts).Consume(ctx, ConsumeRequest{Feature: "ai_credits", TransactionID: "txn_consume"})
			if err := b.Flush(ctx); err != nil {
				t.Fatal(err)
			}

			var want string
			switch v.Customer {
			case "unresolved":
				for _, err := range []error{trackErr, checkErr, consumeErr} {
					if !errors.Is(err, ErrCustomerUnresolved) {
						t.Fatalf("want customer_unresolved, got %v", err)
					}
				}
				for _, route := range []string{routeIngest, routeCheck, routeConsume} {
					if n := f.count(route); n != 0 {
						t.Fatalf("customer_unresolved sent %d to %s", n, route)
					}
				}
				return
			case "option":
				want = v.Options.CustomerID
				if n := f.count(routeLookup); n != 0 {
					t.Fatalf("the caller's Customer was looked up: %d", n)
				}
			case "org":
				want = f.customers[orgID]
				lookups := f.of(routeLookup)
				// One lookup, the track's: a check and a consume look nothing up.
				if len(lookups) != 1 || lookups[0].query.Get("subject_type") != "organization" || lookups[0].query.Get("subject_id") != orgID {
					t.Fatalf("lookups: %+v", lookups)
				}
			default:
				t.Fatalf("an unknown customer outcome %q", v.Customer)
			}
			for _, err := range []error{trackErr, checkErr, consumeErr} {
				if err != nil {
					t.Fatal(err)
				}
			}

			events := f.events(t)
			if len(events) != 1 {
				t.Fatalf("ingest received %d events", len(events))
			}
			sent := map[string]map[string]any{"track": events[0], "check": decoded(t, f.of(routeCheck)), "consume": decoded(t, f.of(routeConsume))}
			for what, body := range sent {
				switch {
				case what == "track" || v.Customer == "option":
					if body["customer_id"] != want || body["subject"] != nil {
						t.Errorf("%s bills %v %v, want %s", what, body["customer_id"], body["subject"], want)
					}
				case !paidBy(body, orgID):
					t.Errorf("%s bills %v %v, want the organization %s", what, body["customer_id"], body["subject"], orgID)
				}
				if got := attributionFields(body); !reflect.DeepEqual(got, v.Attribution) {
					t.Errorf("%s sends %v, want %v", what, got, v.Attribution)
				}
			}
		})
	}
}

// vectorPrincipal is the principal the resource server's middleware builds
// from the vector's claims. Go's middleware refuses a token whose subject or
// actor it does not know (resourceserver.ErrSubject, ErrActor), so no
// handler sees one; for those, the two outside the table, the principal is
// built by hand as a caller could, and FromToken sends it unattributed.
func vectorPrincipal(t *testing.T, is *testissuer.Issuer, rs *resourceserver.ResourceServer, v vector) *resourceserver.Principal {
	t.Helper()
	token := is.AccessToken(vectorResource, v.Claims)
	p, err := rs.VerifyToken(context.Background(), token)
	switch {
	case err == nil && v.Row != nil:
		return p
	case err == nil:
		t.Fatalf("the middleware accepted a token outside the table: %+v", p)
	case v.Row != nil:
		t.Fatalf("the middleware refused a token in the table: %v", err)
	case !errors.Is(err, resourceserver.ErrSubject) && !errors.Is(err, resourceserver.ErrActor):
		t.Fatalf("the middleware refused a token outside the table for another reason: %v", err)
	}

	claim := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	p = &resourceserver.Principal{
		Sub:      claim(v.Claims, "sub"),
		ClientID: claim(v.Claims, "client_id"),
		OrgID:    claim(v.Claims, "org_id"),
		Token:    token,
		Claims:   v.Claims,
	}
	if act, ok := v.Claims["act"].(map[string]any); ok {
		p.Actor = &resourceserver.Actor{Sub: claim(act, "sub"), AgentInstance: claim(act, "agent_instance")}
	}
	if c, ok := v.Claims["third_party_client"].(map[string]any); ok {
		p.ThirdPartyClient = &resourceserver.ThirdPartyClient{ID: claim(c, "id"), Origin: claim(c, "origin")}
	}
	return p
}

// attributionFields are the attribution of a sent body, null when unset, in
// the vectors' shape.
func attributionFields(body map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"actor", "on_behalf_of", "third_party_client_id", "via"} {
		out[k] = body[k]
	}
	return out
}

// attributionOf is a as it is sent.
func attributionOf(t *testing.T, a Attribution) map[string]any {
	t.Helper()
	in := management.SentUsageEventInput{
		Actor:              a.Actor.input(),
		OnBehalfOf:         a.OnBehalfOf.input(),
		ThirdPartyClientID: optional(a.ThirdPartyClientID),
		Via:                a.Via.input(),
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	return attributionFields(body)
}

// paidBy reports whether a check's or a consume's body names the
// organization as its subject, and no customer_id.
func paidBy(body map[string]any, orgID string) bool {
	subject, _ := body["subject"].(map[string]any)
	_, named := body["customer_id"]
	return !named && subject["type"] == "organization" && subject["id"] == orgID
}

// decoded is the one call's JSON body.
func decoded(t *testing.T, calls []call) map[string]any {
	t.Helper()
	if len(calls) != 1 {
		t.Fatalf("%d calls, want 1", len(calls))
	}
	var body map[string]any
	if err := json.Unmarshal(calls[0].body, &body); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestAttributionOfOddPrincipals(t *testing.T) {
	for name, p := range map[string]*resourceserver.Principal{
		"nil":                       nil,
		"no subject":                {OrgID: "org_acme"},
		"an act with no subject":    {Sub: "user_alice", Actor: &resourceserver.Actor{}},
		"an act the table lacks":    {Sub: "user_alice", Actor: &resourceserver.Actor{Sub: "user_bob"}},
		"a subject the table lacks": {Sub: "org_acme"},
	} {
		if a := AttributionOf(p); a != (Attribution{}) {
			t.Errorf("%s: %+v, want unattributed", name, a)
		}
	}
}
