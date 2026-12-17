package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// authzHost plays the authz host's AuthZEN routes.
type authzHost struct {
	srv *httptest.Server

	mu       sync.Mutex
	bodies   []map[string]any
	auth     []string
	allowed  map[string]bool   // resource id -> decision
	gated    map[string]string // resource id -> approval reason
	echo     string            // scope echoed for a check by token
	refuse   int
	code     string
	listed   []map[string]any
	pageSize int
	total    *int
}

func newAuthzHost(t *testing.T) *authzHost {
	h := &authzHost{allowed: map[string]bool{}, gated: map[string]string{}, pageSize: 2}
	mux := http.NewServeMux()
	decide := func(sub map[string]any, res map[string]any) map[string]any {
		id := res["id"].(string)
		d := map[string]any{"decision": h.allowed[id]}
		ctx := map[string]any{}
		if sub["type"] == "token" && h.echo != "" {
			ctx["principal"] = map[string]any{"sub": "user_alice", "scope": h.echo}
		}
		if reason := h.gated[id]; reason != "" {
			ctx["reason"] = reason
			if reason != "approval_queue_full" {
				ctx["approval_request"] = map[string]any{"id": "apr_" + id, "status": "pending", "url": "https://auth.acme.com/approve?approval_request=apr_" + id, "expires_at": "2026-12-09T05:10:00Z", "retry_after": 5}
			}
		}
		if len(ctx) > 0 {
			d["context"] = ctx
		}
		return d
	}
	record := func(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		h.mu.Lock()
		defer h.mu.Unlock()
		h.bodies = append(h.bodies, body)
		h.auth = append(h.auth, r.Header.Get("Authorization"))
		if h.refuse != 0 {
			w.WriteHeader(h.refuse)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": h.code, "message": "refused"}})
			return nil, false
		}
		return body, true
	}
	mux.HandleFunc("POST /access/v1/evaluation", func(w http.ResponseWriter, r *http.Request) {
		body, ok := record(w, r)
		if !ok {
			return
		}
		_ = json.NewEncoder(w).Encode(decide(body["subject"].(map[string]any), body["resource"].(map[string]any)))
	})
	mux.HandleFunc("POST /access/v1/evaluations", func(w http.ResponseWriter, r *http.Request) {
		body, ok := record(w, r)
		if !ok {
			return
		}
		var out []map[string]any
		for _, e := range body["evaluations"].([]any) {
			out = append(out, decide(body["subject"].(map[string]any), e.(map[string]any)["resource"].(map[string]any)))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"evaluations": out})
	})
	mux.HandleFunc("POST /access/v1/search/resource", func(w http.ResponseWriter, r *http.Request) {
		body, ok := record(w, r)
		if !ok {
			return
		}
		start := 0
		if page, ok := body["page"].(map[string]any); ok {
			if tok, ok := page["token"].(string); ok {
				_, _ = fmt.Sscanf(tok, "p%d", &start)
			}
		}
		end := min(start+h.pageSize, len(h.listed))
		res := map[string]any{"results": h.listed[start:end]}
		pg := map[string]any{}
		if end < len(h.listed) {
			pg["next_token"] = fmt.Sprintf("p%d", end)
		}
		if h.total != nil {
			pg["total"] = *h.total
		}
		res["page"] = pg
		_ = json.NewEncoder(w).Encode(res)
	})
	h.srv = httptest.NewServer(mux)
	t.Cleanup(h.srv.Close)
	return h
}

func (h *authzHost) client(t *testing.T) *Client {
	c, err := New(Config{ManagementURL: "https://api.us.pontive.com", AuthzURL: h.srv.URL, Credential: pontive.SecretKey("pontive_sk_test")})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var (
	user  = &resourceserver.Principal{Sub: "user_alice", Kind: resourceserver.KindUser, Scopes: []string{"docs:read"}, Token: "user-token"}
	agent = &resourceserver.Principal{
		Sub: "user_alice", Kind: resourceserver.KindUser, Scopes: []string{"docs:read"}, Token: "delegated-token", Audience: "https://api.acme.com",
		IsDelegated: true, Actor: &resourceserver.Actor{Sub: "agt_1", Kind: resourceserver.KindAgent},
	}
)

func TestAuthzURLFor(t *testing.T) {
	for in, want := range map[string]string{
		"https://api.us.pontive.com":          "https://authz.us.pontive.com",
		"https://api.us.pontive.com/v1":       "https://authz.us.pontive.com",
		"https://api.eu.pontive.com/mgmt/v1/": "https://authz.eu.pontive.com",
		"http://localhost:8080/v1":            "http://localhost:8080",
	} {
		if got := AuthzURLFor(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if pontive.ManagementAudience("https://API.us.pontive.com:443/mgmt/v1") != "https://api.us.pontive.com" {
		t.Fatal(pontive.ManagementAudience("https://API.us.pontive.com:443/mgmt/v1"))
	}
}

func TestCheck(t *testing.T) {
	h := newAuthzHost(t)
	h.allowed["doc_1"] = true
	c := h.client(t)
	ctx := context.Background()

	ok, err := c.Check(ctx, user, "doc:read", Resource{Type: "doc", ID: "doc_1"})
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	body := h.bodies[0]
	if sub := body["subject"].(map[string]any); sub["type"] != "user" || sub["id"] != "user_alice" {
		t.Fatalf("subject %v", sub)
	}
	if body["action"].(map[string]any)["name"] != "doc:read" || h.auth[0] != "Bearer pontive_sk_test" {
		t.Fatalf("body %v auth %v", body, h.auth)
	}
	if ok, _ := c.Check(ctx, user, "doc:read", Resource{Type: "doc", ID: "doc_2"}); ok {
		t.Fatal("a denial was allowed")
	}

	// The scope conjunct: a token without the API's scope is denied, and
	// nothing is asked (pontive-spec 56 D7).
	asked := len(h.bodies)
	if ok, _ := c.Check(ctx, user, "doc:read", Resource{Type: "doc", ID: "doc_1"}, CheckOptions{Scopes: []string{"docs:write"}}); ok {
		t.Fatal("scope conjunct ignored")
	}
	answers, err := c.CheckBatch(ctx, user, []CheckItem{{Permission: "doc:read", Resource: Resource{Type: "doc", ID: "doc_1"}}}, CheckOptions{Scopes: []string{"docs:write"}})
	if err != nil || len(answers) != 1 || answers[0].Allowed {
		t.Fatalf("a batch without the scope: %+v, %v", answers, err)
	}
	if len(h.bodies) != asked {
		t.Fatalf("a check its scopes refuse was asked: %v", h.bodies[asked:])
	}
}

// An action check its scopes refuse asks nothing, so it neither spends an
// approval nor asks a person for one (pontive-spec 56 D7, §15).
func TestScopesAreTestedBeforeAnActionCheck(t *testing.T) {
	h := newAuthzHost(t)
	h.allowed["inv42"] = true
	c := h.client(t)
	ok, err := c.Check(context.Background(), agent, "invoice_pay", Resource{Type: "invoice", ID: "inv42"}, CheckOptions{
		Scopes:   []string{"invoices:write"},
		Approval: &approval.Context{Summary: "Pay INV-0042"},
	})
	if ok || err != nil {
		t.Fatalf("an action check without the scope: %v, %v", ok, err)
	}
	if len(h.bodies) != 0 {
		t.Fatalf("an action check its scopes refuse was asked: %v", h.bodies)
	}
}

func TestDelegatedChecksAreByToken(t *testing.T) {
	h := newAuthzHost(t)
	h.allowed["doc_1"] = true
	h.echo = "docs:read docs:write"
	c := h.client(t)

	ok, err := c.Check(context.Background(), agent, "doc:read", Resource{Type: "doc", ID: "doc_1"}, CheckOptions{Scopes: []string{"docs:read"}})
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if sub := h.bodies[0]["subject"].(map[string]any); sub["type"] != "token" || sub["id"] != "delegated-token" {
		t.Fatalf("a delegated principal was checked by subject: %v", sub)
	}
	// pontive-spec 58 §12 finding 2: the API's identifier goes with it.
	if props, _ := h.bodies[0]["subject"].(map[string]any)["properties"].(map[string]any); props["audience"] != "https://api.acme.com" {
		t.Fatalf("a check by token without its audience: %v", h.bodies[0]["subject"])
	}

	_, err = c.ListAccessible(context.Background(), agent, ListParams{ResourceType: "doc"})
	if !errors.Is(err, ErrDelegatedPermissionRequired) {
		t.Fatalf("delegated listing without a permission: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	h := newAuthzHost(t)
	c := h.client(t)
	h.refuse, h.code = 401, "invalid_token"
	_, err := c.Check(context.Background(), agent, "doc:read", Resource{Type: "doc", ID: "d"})
	var e *Error
	if !errors.Is(err, ErrInvalidToken) || !errors.As(err, &e) || e.Status != 401 || e.Message != "refused" {
		t.Fatalf("%v", err)
	}
	h.refuse, h.code = 403, "forbidden"
	if _, err := c.Check(context.Background(), user, "doc:read", Resource{Type: "doc", ID: "d"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("%v", err)
	}
	h.refuse, h.code = 403, "actor_refused"
	if _, err := c.Check(context.Background(), agent, "doc:read", Resource{Type: "doc", ID: "d"}); !errors.Is(err, ErrActorRefused) {
		t.Fatalf("%v", err)
	}
}

func TestCheckBatchChunksBy100(t *testing.T) {
	h := newAuthzHost(t)
	c := h.client(t)
	items := make([]CheckItem, 250)
	for i := range items {
		id := fmt.Sprintf("doc_%d", i)
		items[i] = CheckItem{Permission: "doc:read", Resource: Resource{Type: "doc", ID: id}}
		h.allowed[id] = i%2 == 0
	}
	out, err := c.CheckBatch(context.Background(), user, items)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 250 || !out[0].Allowed || out[1].Allowed || !out[248].Allowed || len(h.bodies) != 3 {
		t.Fatalf("answers %d, requests %d", len(out), len(h.bodies))
	}
	if h.bodies[0]["options"].(map[string]any)["evaluations_semantic"] != "execute_all" {
		t.Fatal(h.bodies[0])
	}
}

func TestListAccessible(t *testing.T) {
	h := newAuthzHost(t)
	h.listed = []map[string]any{
		{"type": "doc", "id": "doc_1", "properties": map[string]any{"name": "One", "roles": []string{"viewer"}, "organization_id": "org_1"}},
		{"type": "doc", "id": "doc_2", "properties": map[string]any{"name": "Two"}},
		{"type": "doc", "id": ""},
	}
	total := 3
	h.total = &total
	c := h.client(t)
	page, err := c.ListAccessible(context.Background(), user, ListParams{ResourceType: "doc", Permission: "doc:read", OrganizationID: "org_1", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Data) != 2 || page.Data[0].Name != "One" || page.Data[0].Roles[0] != "viewer" || page.Data[1].Roles == nil ||
		page.NextPageToken != "p2" || page.Total != 3 {
		t.Fatalf("%+v", page)
	}
	body := h.bodies[0]
	if body["context"].(map[string]any)["organization_id"] != "org_1" || body["page"].(map[string]any)["limit"] != float64(2) {
		t.Fatal(body)
	}

	// Without the API's scopes, nothing is asked.
	n := len(h.bodies)
	page, err = c.ListAccessible(context.Background(), user, ListParams{ResourceType: "doc"}, CheckOptions{Scopes: []string{"docs:write"}})
	if err != nil || len(page.Data) != 0 || len(h.bodies) != n {
		t.Fatalf("%+v %v", page, err)
	}
}

type chunk struct{ doc, text string }

func chunkDoc(c chunk) string { return c.doc }

func TestFilterAccessible(t *testing.T) {
	h := newAuthzHost(t)
	h.allowed["doc_1"] = true
	h.allowed["doc_3"] = true
	c := h.client(t)
	items := []chunk{{"doc_1", "a"}, {"doc_2", "b"}, {"doc_1", "c"}, {"", "d"}, {"doc_3", "e"}}
	idOf := func(c chunk) string { return c.doc }

	got, err := FilterAccessible(context.Background(), c, user, items, idOf, FilterOptions{ResourceType: "doc", Permission: "doc:read"})
	if err != nil {
		t.Fatal(err)
	}
	if texts(got) != "ace" || len(h.bodies) != 1 || len(h.bodies[0]["evaluations"].([]any)) != 3 {
		t.Fatalf("by batch: %s, %d requests", texts(got), len(h.bodies))
	}

	// By listing, paging, an ancestor listed via a descendant granting nothing.
	h.listed = []map[string]any{
		{"type": "doc", "id": "doc_1"},
		{"type": "doc", "id": "doc_2", "properties": map[string]any{"via_descendant": true}},
		{"type": "doc", "id": "doc_3"},
	}
	got, err = FilterAccessible(context.Background(), c, user, items, idOf, FilterOptions{ResourceType: "doc", Permission: "doc:read", Threshold: AlwaysList})
	if err != nil || texts(got) != "ace" {
		t.Fatalf("by listing: %s %v", texts(got), err)
	}

	_, err = FilterAccessible(context.Background(), c, user, items, idOf, FilterOptions{ResourceType: "doc", Permission: "doc:read", Threshold: AlwaysList, MaxListed: 2})
	var tooLarge *ListingTooLargeError
	if !errors.Is(err, ErrListingTooLarge) || !errors.As(err, &tooLarge) || tooLarge.MaxListed != 2 {
		t.Fatalf("cap: %v", err)
	}
}

func texts(cs []chunk) string {
	var b strings.Builder
	for _, c := range cs {
		b.WriteString(c.text)
	}
	return b.String()
}

func TestClientCredentialsAndConfig(t *testing.T) {
	if _, err := New(Config{ManagementURL: "https://api.us.pontive.com", Credential: pontive.ClientCredentials{ClientID: "svc", ClientSecret: "s"}}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal(err)
	}
	if _, err := New(Config{Credential: pontive.SecretKey("k")}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal(err)
	}

	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": "x", "authorization_endpoint": "x", "jwks_uri": "x", "token_endpoint": "http://" + r.Host + "/token",
			})
		case "/token":
			_ = r.ParseForm()
			if r.Form.Get("resource") != "https://api.us.pontive.com" {
				t.Errorf("resource %q", r.Form.Get("resource"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "svc-token", "expires_in": 600})
		}
	}))
	defer issuer.Close()
	h := newAuthzHost(t)
	c, err := New(Config{
		ManagementURL: "https://api.us.pontive.com/v1", AuthzURL: h.srv.URL, Issuer: issuer.URL,
		Credential: pontive.ClientCredentials{ClientID: "sa_1", ClientSecret: "s"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := c.Check(context.Background(), user, "doc:read", Resource{Type: "doc", ID: "d"}); err != nil {
			t.Fatal(err)
		}
	}
	if h.auth[0] != "Bearer svc-token" || h.auth[1] != "Bearer svc-token" {
		t.Fatal(h.auth)
	}
}

func TestApprovalRequired(t *testing.T) {
	h := newAuthzHost(t)
	c := h.client(t)
	ctx := context.Background()
	h.gated["inv42"] = "approval_required"
	inv := Resource{Type: "invoice", ID: "inv42"}

	// A plain check reports the approval; it is not an action check.
	ok, err := c.Check(ctx, agent, "invoice_pay", inv)
	var ar *ApprovalRequiredError
	if ok || !errors.As(err, &ar) || !errors.Is(err, approval.ErrRequired) || ar.RequestID() != "apr_inv42" ||
		ar.URL() != "https://auth.acme.com/approve?approval_request=apr_inv42" || ar.RetryAfter != 5*time.Second ||
		ar.Request.ExpiresAt.IsZero() || ar.Action != "invoice_pay" || ar.ResourceType != "invoice" || ar.ResourceID != "inv42" {
		t.Fatalf("%v %+v", err, ar)
	}
	if _, has := h.bodies[0]["context"]; has {
		t.Fatalf("a plain check sent a context: %v", h.bodies[0])
	}

	// An action check sends context.approval, by token even for a principal
	// that is not delegated (a third-party client is told apart only by it).
	third := &resourceserver.Principal{Sub: "user_alice", Kind: resourceserver.KindUser, Token: "third-party-token"}
	_, err = c.Check(ctx, third, "invoice_pay", inv, CheckOptions{Approval: &approval.Context{Summary: "Pay INV-0042", DetailsDigest: "sha256:ab", RequestID: "apr_0"}})
	if !errors.Is(err, approval.ErrRequired) {
		t.Fatal(err)
	}
	b := h.bodies[1]
	sub := b["subject"].(map[string]any)
	cx := b["context"].(map[string]any)
	ap := cx["approval"].(map[string]any)
	if _, has := sub["properties"]; has {
		t.Fatalf("a principal with no Audience sent properties: %v", sub)
	}
	if sub["type"] != "token" || sub["id"] != "third-party-token" || ap["summary"] != "Pay INV-0042" || ap["details_digest"] != "sha256:ab" || cx["approval_request_id"] != "apr_0" {
		t.Fatalf("action check: %v", b)
	}
	// The zero Context is still an action check.
	_, _ = c.Check(ctx, third, "invoice_pay", inv, CheckOptions{Approval: &approval.Context{}})
	if _, has := h.bodies[2]["context"].(map[string]any)["approval"]; !has {
		t.Fatalf("empty approval: %v", h.bodies[2])
	}

	// Denied and expired are their own reasons; without the API's scopes it is a plain deny.
	h.gated["inv42"] = "approval_denied"
	if _, err := c.Check(ctx, agent, "invoice_pay", inv); !errors.Is(err, approval.ErrDenied) {
		t.Fatal(err)
	}
	if ok, err := c.Check(ctx, user, "invoice_pay", inv, CheckOptions{Scopes: []string{"invoices:write"}}); ok || err != nil {
		t.Fatalf("without the scope: %v %v", ok, err)
	}

	// A batch answers per item, never failing the whole.
	h.gated["inv42"] = "approval_required"
	h.gated["inv43"] = "approval_queue_full"
	h.allowed["inv44"] = true
	answers, err := c.CheckBatch(ctx, agent, []CheckItem{
		{Permission: "invoice_pay", Resource: inv},
		{Permission: "invoice_pay", Resource: Resource{Type: "invoice", ID: "inv43"}},
		{Permission: "invoice_pay", Resource: Resource{Type: "invoice", ID: "inv44"}},
		{Permission: "invoice_pay", Resource: Resource{Type: "invoice", ID: "inv45"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if answers[0].Allowed || !errors.As(answers[0].Err, &ar) || ar.RequestID() != "apr_inv42" ||
		!errors.Is(answers[1].Err, approval.ErrQueueFull) || !errors.As(answers[1].Err, &ar) || ar.Request != nil ||
		!answers[2].Allowed || answers[2].Err != nil || answers[3].Allowed || answers[3].Err != nil {
		t.Fatalf("%+v", answers)
	}
}

func TestFilterAndListWithApprovals(t *testing.T) {
	h := newAuthzHost(t)
	c := h.client(t)
	ctx := context.Background()
	h.allowed["d1"] = true
	h.gated["d2"] = "approval_required"
	chunks := []chunk{{"d1", "a"}, {"d2", "b"}, {"d3", "c"}}
	opts := FilterOptions{ResourceType: "doc", Permission: "doc:read"}

	kept, err := FilterAccessible(ctx, c, agent, chunks, chunkDoc, opts)
	if err != nil || texts(kept) != "a" {
		t.Fatalf("left out: %v %v", texts(kept), err)
	}
	opts.FailOnApprovalRequired = true
	_, err = FilterAccessible(ctx, c, agent, chunks, chunkDoc, opts)
	var ar *ApprovalRequiredError
	if !errors.As(err, &ar) || ar.ResourceID != "d2" || ar.RequestID() != "apr_d2" {
		t.Fatalf("fail: %v", err)
	}

	// By listing: rows carry approval_required.
	h.listed = []map[string]any{
		{"type": "doc", "id": "d1", "properties": map[string]any{"name": "One"}},
		{"type": "doc", "id": "d2", "approval_required": true},
		{"type": "doc", "id": "d3", "properties": map[string]any{"approval_required": true}},
	}
	page, err := c.ListAccessible(ctx, agent, ListParams{ResourceType: "doc", Permission: "doc:read", Limit: 10})
	if err != nil || page.Data[0].ApprovalRequired || !page.Data[1].ApprovalRequired {
		t.Fatalf("%+v %v", page, err)
	}
	opts.Threshold = AlwaysList
	opts.FailOnApprovalRequired = false
	if kept, err := FilterAccessible(ctx, c, agent, chunks, chunkDoc, opts); err != nil || texts(kept) != "a" {
		t.Fatalf("listing left out: %v %v", texts(kept), err)
	}
	opts.FailOnApprovalRequired = true
	if _, err := FilterAccessible(ctx, c, agent, chunks, chunkDoc, opts); !errors.As(err, &ar) || ar.ResourceID != "d2" || ar.Request != nil || !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("listing fail: %v", err)
	}
}
