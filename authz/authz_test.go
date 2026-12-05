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

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// authzHost plays the authz host's AuthZEN routes.
type authzHost struct {
	srv *httptest.Server

	mu       sync.Mutex
	bodies   []map[string]any
	auth     []string
	allowed  map[string]bool // resource id -> decision
	echo     string          // scope echoed for a check by token
	refuse   int
	code     string
	listed   []map[string]any
	pageSize int
	total    *int
}

func newAuthzHost(t *testing.T) *authzHost {
	h := &authzHost{allowed: map[string]bool{}, pageSize: 2}
	mux := http.NewServeMux()
	decide := func(sub map[string]any, res map[string]any) map[string]any {
		d := map[string]any{"decision": h.allowed[res["id"].(string)]}
		if sub["type"] == "token" && h.echo != "" {
			d["context"] = map[string]any{"principal": map[string]any{"sub": "user_alice", "scope": h.echo}}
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
		Sub: "user_alice", Kind: resourceserver.KindUser, Scopes: []string{"docs:read"}, Token: "delegated-token",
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

	// The scope conjunct: a token without the API's scope is denied.
	if ok, _ := c.Check(ctx, user, "doc:read", Resource{Type: "doc", ID: "doc_1"}, CheckOptions{Scopes: []string{"docs:write"}}); ok {
		t.Fatal("scope conjunct ignored")
	}
}

func TestDelegatedChecksAreByToken(t *testing.T) {
	h := newAuthzHost(t)
	h.allowed["doc_1"] = true
	h.echo = "docs:read docs:write"
	c := h.client(t)

	ok, err := c.Check(context.Background(), agent, "doc:read", Resource{Type: "doc", ID: "doc_1"}, CheckOptions{Scopes: []string{"docs:write"}})
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if sub := h.bodies[0]["subject"].(map[string]any); sub["type"] != "token" || sub["id"] != "delegated-token" {
		t.Fatalf("a delegated principal was checked by subject: %v", sub)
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
	if len(out) != 250 || !out[0] || out[1] || !out[248] || len(h.bodies) != 3 {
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
