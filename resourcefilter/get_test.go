package resourcefilter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/management"
)

const alice = `{
	"kind": "conditional",
	"conditions": {
		"subtrees": [{"type": "folder", "external_id": "fin", "include_self": false, "roles": ["editor"]}],
		"resources": [{"type": "doc", "external_id": "doc-4", "roles": ["viewer"]}]
	},
	"more_actions": {"doc:update": {"kind": "conditional", "conditions": {"subtrees": [{"type": "folder", "external_id": "fin", "include_self": false}]}}}
}`

// seen is one request the fake authz host answered.
type seen struct {
	method, path, ifNoneMatch string
	body                      map[string]any
}

// authzHost is the authz host, answering each request with the next of
// answers (the last one repeats).
func authzHost(t *testing.T, answers ...http.HandlerFunc) (*management.Client, func() []seen) {
	t.Helper()
	var mu sync.Mutex
	var calls []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		s := seen{method: r.Method, path: r.URL.Path, ifNoneMatch: r.Header.Get("If-None-Match")}
		_ = json.Unmarshal(raw, &s.body)
		mu.Lock()
		calls = append(calls, s)
		n := len(calls)
		mu.Unlock()
		answers[min(n, len(answers))-1](w, r)
	}))
	t.Cleanup(srv.Close)
	client, err := management.New(management.Config{
		Credential:    pontive.SecretKey("pontive_sk_us_test"),
		ManagementURL: srv.URL,
		AuthzURL:      srv.URL,
		MaxRetries:    -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client, func() []seen {
		mu.Lock()
		defer mu.Unlock()
		return append([]seen(nil), calls...)
	}
}

func answer(status int, body, etag string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func request() *management.ResourceFilterRequest {
	return &management.ResourceFilterRequest{
		Subject:  &management.AuthZENSubject{Type: management.Ptr("user"), ID: management.Ptr("user_alice")},
		Action:   &management.AuthZENAction{Name: management.Ptr("doc:read")},
		Resource: &management.AuthZENResource{Type: management.Ptr("doc")},
	}
}

func TestGetAsksTheAuthzHostAndKeepsTheETag(t *testing.T) {
	client, calls := authzHost(t, answer(http.StatusOK, alice, `"rf-1"`))
	f, err := Get(context.Background(), client, request(), GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if f.ETag() != `"rf-1"` || f.Kind() != KindConditional {
		t.Fatalf("etag %q, kind %q", f.ETag(), f.Kind())
	}
	c := calls()[0]
	if c.method != http.MethodPost || c.path != "/v1/resource-filters" || c.ifNoneMatch != "" {
		t.Fatalf("asked %s %s, If-None-Match %q", c.method, c.path, c.ifNoneMatch)
	}
	if action, _ := c.body["action"].(map[string]any); action["name"] != "doc:read" {
		t.Fatalf("action %v", c.body["action"])
	}
	org := "acct-7"
	got, err := f.Explain(ExplainRow{ID: "doc-1", Organization: &org, Ancestors: []string{"org:acct-7", "folder:fin"}}, "doc:update")
	if err != nil || got == nil || got.Matched != MatchSubtree || got.Entry.ExternalID != "fin" {
		t.Fatalf("explain: %+v, %v", got, err)
	}
}

func TestGetRevalidatesThePreviousFilter(t *testing.T) {
	client, calls := authzHost(t, answer(http.StatusOK, alice, `"rf-1"`), answer(http.StatusNotModified, "", `"rf-1"`))
	first, err := Get(context.Background(), client, request(), GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	again, err := Get(context.Background(), client, request(), GetOptions{Previous: first})
	if err != nil {
		t.Fatal(err)
	}
	if again != first {
		t.Fatal("a 304 did not return the previous filter itself")
	}
	if got := calls()[1].ifNoneMatch; got != `"rf-1"` {
		t.Fatalf("If-None-Match %q", got)
	}
}

func TestGetSendsNoIfNoneMatchWithoutAnETag(t *testing.T) {
	client, calls := authzHost(t, answer(http.StatusOK, alice, ""))
	first, err := Get(context.Background(), client, request(), GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Get(context.Background(), client, request(), GetOptions{Previous: first}); err != nil {
		t.Fatal(err)
	}
	if got := calls()[1].ifNoneMatch; got != "" {
		t.Fatalf("If-None-Match %q for a filter with no ETag", got)
	}
}

func TestGetReturnsA304WithoutAPreviousFilter(t *testing.T) {
	client, _ := authzHost(t, answer(http.StatusNotModified, "", ""))
	_, err := Get(context.Background(), client, request(), GetOptions{})
	var apiErr *management.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotModified {
		t.Fatalf("got %v, want the 304 as a *management.APIError", err)
	}
}

func TestGetGivesAChangedAnswerAsANewFilter(t *testing.T) {
	client, _ := authzHost(t, answer(http.StatusOK, alice, `"rf-1"`), answer(http.StatusOK, `{"kind":"none","reason":"principal_inactive"}`, `"rf-2"`))
	first, err := Get(context.Background(), client, request(), GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	next, err := Get(context.Background(), client, request(), GetOptions{Previous: first})
	if err != nil {
		t.Fatal(err)
	}
	if next == first || next.Kind() != KindNone || next.Reason() != "principal_inactive" || next.ETag() != `"rf-2"` {
		t.Fatalf("got %+v", next)
	}
}

func TestGetRefusesAnAnswerItCannotRead(t *testing.T) {
	for body, code := range map[string]string{
		`{"kind":"partial"}`: CodeUnknownKind,
		`{"kind":"conditional","conditions":{"resources":[{"type":"doc","id":"res_1","external_id":"doc-1"}]}}`: CodeInvalidAnswer,
		`{"kind":"conditional","conditions":{"resources":[{"type":"doc","id":"res_1","include_self":true}]}}`:   CodeUnknownField,
		`{"kind":"all","granted_until":"2027-01-01"}`:                                                           CodeUnknownField,
		`{"kind":"conditional","conditions":{"resources":[{"type":"doc","id":"res_1","weight":2}]}}`:            CodeUnknownField,
		`{"kind":"conditional","conditions":{"organizations":[],"tags":["blue"]}}`:                              CodeUnknownField,
		`{"kind":"all","more_actions":{"doc:update":{"kind":"all","expires_at":"2027-01-01"}}}`:                 CodeUnknownField,
		`{"kind":5}`: CodeInvalidAnswer,
		`{"kind":`:   CodeInvalidAnswer,
		``:           CodeInvalidAnswer,
	} {
		client, _ := authzHost(t, answer(http.StatusOK, body, ""))
		_, err := Get(context.Background(), client, request(), GetOptions{})
		var rfErr *Error
		if !errors.As(err, &rfErr) || rfErr.Code != code {
			t.Errorf("%s: got %v, want an *Error %s", body, err, code)
		}
	}
}

func TestGetPassesAPIRefusalsThrough(t *testing.T) {
	client, _ := authzHost(t, answer(http.StatusBadRequest, `{"error":{"code":"unknown_resource_type","message":"no such type"}}`, ""))
	_, err := Get(context.Background(), client, request(), GetOptions{})
	var apiErr *management.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest || apiErr.Code != "unknown_resource_type" {
		t.Fatalf("got %v", err)
	}
}

func TestGetNeedsAClient(t *testing.T) {
	if _, err := Get(context.Background(), nil, request(), GetOptions{}); err == nil {
		t.Fatal("no error without a client")
	}
}

func TestFromResponseReadsAnAnswerKeptElsewhere(t *testing.T) {
	var resp management.ResourceFilterResponse
	if err := json.Unmarshal([]byte(alice), &resp); err != nil {
		t.Fatal(err)
	}
	f, err := FromResponse(&resp)
	if err != nil {
		t.Fatal(err)
	}
	if f.ETag() != "" || f.WithETag(`"rf-1"`).ETag() != `"rf-1"` || f.ETag() != "" {
		t.Fatal("WithETag changed the filter it copies")
	}
	update, err := f.Action("doc:update")
	if err != nil || update.Kind() != KindConditional {
		t.Fatalf("doc:update: %v", err)
	}
	var rfErr *Error
	if _, err := f.Action("doc:share"); !errors.As(err, &rfErr) || rfErr.Code != CodeUnknownAction {
		t.Fatalf("doc:share: %v", err)
	}

	resp.Kind = "partial"
	if _, err := FromResponse(&resp); !errors.As(err, &rfErr) || rfErr.Code != CodeUnknownKind {
		t.Fatalf("an unknown kind: %v", err)
	}
	if _, err := FromResponse(nil); !errors.As(err, &rfErr) || rfErr.Code != CodeInvalidAnswer {
		t.Fatalf("nil: %v", err)
	}
}

func TestGetCallsTheCallersOnResponseToo(t *testing.T) {
	client, _ := authzHost(t, answer(http.StatusOK, alice, `"rf-1"`))
	var theirs string
	f, err := Get(context.Background(), client, request(), GetOptions{RequestOptions: []management.RequestOption{
		management.OnResponse(func(r *http.Response) { theirs = r.Header.Get("ETag") }),
	}})
	if err != nil || theirs != `"rf-1"` || f.ETag() != `"rf-1"` {
		t.Fatalf("theirs %q, filter %v, err %v", theirs, f, err)
	}
}
