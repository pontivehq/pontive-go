package decisions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pontivehq/pontive-go/approval"
)

// The shared call digest vectors of pontive-spec 56 §5.1 and 58 §12
// finding 1, the same file in pontkit, pontive-python and pontive-go.
type callDigestVector struct {
	Name  string `json:"name"`
	Route *struct {
		Method   string `json:"method"`
		Template string `json:"template"`
		Target   string `json:"target"`
	} `json:"route"`
	Call       string          `json:"call"`
	Arguments  json.RawMessage `json:"arguments"`
	Canonical  string          `json:"canonical"`
	CallDigest string          `json:"call_digest"`
}

func TestCallDigestVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/call-digest-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []callDigestVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			sum := sha256.Sum256([]byte(v.Canonical))
			if got := "sha256:" + hex.EncodeToString(sum[:]); got != v.CallDigest {
				t.Fatalf("the vector's canonical text hashes to %s, not its call_digest", got)
			}
			got, err := Call{Name: v.Call, Arguments: v.Arguments}.Digest()
			if err != nil || got != v.CallDigest {
				t.Fatalf("Digest: %s, %v; want %s", got, err, v.CallDigest)
			}
			// The canonical text itself, so a mismatch shows where.
			args := v.Arguments
			if string(args) == "null" {
				args = json.RawMessage("{}")
			}
			name, _ := json.Marshal(v.Call)
			canonical, err := approval.Canonicalize([]byte(`{"call":` + string(name) + `,"arguments":` + string(args) + `}`))
			if err != nil || string(canonical) != v.Canonical {
				t.Fatalf("canonical\n%s\nwant\n%s (%v)", canonical, v.Canonical, err)
			}
			if v.Route != nil {
				checkRouteVector(t, v)
			}
		})
	}
}

// checkRouteVector serves the route's target through an http.ServeMux
// pattern of its template and checks RouteCall gives the vector's call.
func checkRouteVector(t *testing.T, v callDigestVector) {
	t.Helper()
	var got Call
	var gerr error
	served := false
	mux := http.NewServeMux()
	mux.HandleFunc(v.Route.Method+" "+v.Route.Template, func(w http.ResponseWriter, r *http.Request) {
		served = true
		got, gerr = RouteCall(r)
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(v.Route.Method, v.Route.Target, nil))
	if !served || gerr != nil {
		t.Fatalf("RouteCall: served %v, %v", served, gerr)
	}
	args, err := json.Marshal(got.Arguments)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != v.Call || !sameJSON(args, v.Arguments) {
		t.Fatalf("RouteCall %s %s, want %s %s", got.Name, args, v.Call, v.Arguments)
	}
	if d, err := got.Digest(); err != nil || d != v.CallDigest {
		t.Fatalf("the route's digest %s, %v; want %s", d, err, v.CallDigest)
	}

	// RouteCallFor, from the method, the template, the path parameters a
	// gateway matched and the query as sent, gives the same call.
	path, rawQuery, _ := strings.Cut(v.Route.Target, "?")
	params := map[string]string{}
	segments := strings.Split(path, "/")
	for i, seg := range strings.Split(v.Route.Template, "/") {
		if name, ok := strings.CutPrefix(seg, "{"); ok {
			value, err := url.PathUnescape(segments[i])
			if err != nil {
				t.Fatal(err)
			}
			params[strings.TrimSuffix(name, "}")] = value
		}
	}
	method := strings.ToLower(v.Route.Method)
	built, err := RouteCallFor(method, v.Route.Template, params, rawQuery)
	if err != nil || !reflect.DeepEqual(built, got) {
		t.Fatalf("RouteCallFor %#v, %v\nwant RouteCall's %#v", built, err, got)
	}
	if d, err := built.Digest(); err != nil || d != v.CallDigest {
		t.Fatalf("RouteCallFor's digest %s, %v; want %s", d, err, v.CallDigest)
	}
}

// RouteCallFor writes a template as RouteCall writes a pattern's, and
// tells the caller's query from the server's mistakes.
func TestRouteCallFor(t *testing.T) {
	// A wildcard to the path's end, and {$}, as http.ServeMux routes them.
	for _, c := range []struct {
		pattern, template, target string
		params                    map[string]string
	}{
		{"GET /v1/files/{path...}", "/v1/files/{path...}", "/v1/files/a/b%20c.txt?v=2", map[string]string{"path": "a/b c.txt"}},
		{"GET /v1/reports/{$}", "/v1/reports/{$}", "/v1/reports/", nil},
		{"POST /v1/{org}/members/{user}", "/v1/{org}/members/{user}", "/v1/org_1/members/user_1", map[string]string{"org": "org_1", "user": "user_1"}},
	} {
		var want Call
		mux := http.NewServeMux()
		mux.HandleFunc(c.pattern, func(w http.ResponseWriter, r *http.Request) { want, _ = RouteCall(r) })
		method, _, _ := strings.Cut(c.pattern, " ")
		mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, c.target, nil))
		_, rawQuery, _ := strings.Cut(c.target, "?")
		got, err := RouteCallFor(method, c.template, c.params, rawQuery)
		if err != nil || want.Name == "" || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %#v, %v; want %#v", c.pattern, got, err, want)
		}
	}

	// A query that does not decode is the caller's.
	if _, err := RouteCallFor("POST", "/v1/invoices/{id}/pay", map[string]string{"id": "INV-1"}, "a=%zz"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("a query that does not decode: %v", err)
	}
	// The rest are the server's.
	for name, c := range map[string]struct {
		method, template string
		params           map[string]string
	}{
		"no method":            {"", "/v1/invoices/{id}/pay", map[string]string{"id": "INV-1"}},
		"no leading slash":     {"POST", "v1/invoices/{id}/pay", map[string]string{"id": "INV-1"}},
		"a pattern":            {"POST", "POST /v1/invoices/{id}/pay", map[string]string{"id": "INV-1"}},
		"a parameter missing":  {"POST", "/v1/invoices/{id}/pay", nil},
		"a parameter too many": {"POST", "/v1/invoices/{id}/pay", map[string]string{"id": "INV-1", "org": "org_1"}},
		"a parameter misnamed": {"POST", "/v1/invoices/{id}/pay", map[string]string{"invoice": "INV-1"}},
	} {
		if _, err := RouteCallFor(c.method, c.template, c.params, ""); err == nil || errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRouteTemplate(t *testing.T) {
	for _, c := range []struct {
		pattern, template string
		names             []string
	}{
		{"POST /v1/invoices/{id}/pay", "/v1/invoices/{id}/pay", []string{"id"}},
		{"GET api.acme.test/v1/files/{path...}", "/v1/files/{path}", []string{"path"}},
		{"api.acme.test/v1/{org}/members/{user}", "/v1/{org}/members/{user}", []string{"org", "user"}},
		{"GET /{$}", "/", nil},
		{"/v1/reports/{$}", "/v1/reports/", nil},
		{"DELETE  /v1/keys/{key}", "/v1/keys/{key}", []string{"key"}},
		{"/", "/", nil},
	} {
		template, names, ok := routeTemplate(c.pattern)
		if !ok || template != c.template || !slices.Equal(names, c.names) {
			t.Errorf("routeTemplate(%q) = %q %q %v, want %q %q", c.pattern, template, names, ok, c.template, c.names)
		}
	}
	if _, _, ok := routeTemplate(""); ok {
		t.Error("an empty pattern has a template")
	}
}

func TestRouteCallNeedsAPattern(t *testing.T) {
	if _, err := RouteCall(httptest.NewRequest(http.MethodPost, "/v1/invoices/INV-1/pay", nil)); !errors.Is(err, ErrNoRoutePattern) {
		t.Fatalf("a request no pattern matched: %v", err)
	}
}

func TestCallDigestRefuses(t *testing.T) {
	for name, c := range map[string]Call{
		"no name":                {Arguments: map[string]any{"a": 1}},
		"arguments not JSON":     {Name: "pay_invoice", Arguments: make(chan int)},
		"a member named twice":   {Name: "pay_invoice", Arguments: json.RawMessage(`{"invoice_id":"INV-1","invoice_id":"INV-2"}`)},
		"a number JSON can't be": {Name: "pay_invoice", Arguments: json.RawMessage(`{"n":1e400}`)},
	} {
		if d, err := c.Digest(); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: %q, %v; want ErrInvalidRequest", name, d, err)
		}
	}
	// A map and the same JSON digest alike.
	a, _ := Call{Name: "pay_invoice", Arguments: map[string]any{"amount": 2500, "invoice_id": "INV-0042"}}.Digest()
	b, _ := Call{Name: "pay_invoice", Arguments: json.RawMessage(`{"invoice_id": "INV-0042", "amount": 2500.0}`)}.Digest()
	if a == "" || a != b {
		t.Fatalf("a map %s and its JSON %s digest apart", a, b)
	}
}

// pontive-spec 56 §6.2, 58 §12 finding 3: the map's id, then the
// idempotency_key argument, then {session}:{id}.
func TestToolTransactionID(t *testing.T) {
	for _, c := range []struct {
		name, mapped, args, session, id, want string
		err                                   error
	}{
		{"the map's wins", "txn_mapped", `{"idempotency_key":"key_1"}`, "s1", "7", "txn_mapped", nil},
		{"the argument", "", `{"invoice_id":"INV-1","idempotency_key":"key_1"}`, "s1", "7", "key_1", nil},
		{"the argument, stateless", "", `{"idempotency_key":"key_1"}`, "", "7", "key_1", nil},
		{"an escaped argument", "", `{"idempotency_key":"kéy"}`, "", "7", "kéy", nil},
		{"an empty argument is none", "", `{"idempotency_key":""}`, "s1", "7", "s1:7", nil},
		{"a number argument is none", "", `{"idempotency_key":42}`, "s1", "7", "s1:7", nil},
		{"a null argument is none", "", `{"idempotency_key":null}`, "s1", "7", "s1:7", nil},
		{"an object argument is none", "", `{"idempotency_key":{"v":"key_1"}}`, "s1", "7", "s1:7", nil},
		{"a nested key is not the argument", "", `{"options":{"idempotency_key":"key_1"}}`, "s1", "7", "s1:7", nil},
		{"arguments not an object", "", `["idempotency_key","key_1"]`, "s1", "7", "s1:7", nil},
		{"no arguments", "", ``, "s1", "7", "s1:7", nil},
		{"a string request id", "", `{}`, "s1", `"c-7"`, "s1:c-7", nil},
		{"a number request id as sent", "", `{}`, "s1", "7.0", "s1:7.0", nil},
		{"stateless, no argument", "", `{"invoice_id":"INV-1"}`, "", "7", "", ErrTransactionIDRequired},
		{"no request id", "", `{}`, "s1", "", "", ErrTransactionIDRequired},
		{"a null request id", "", `{}`, "s1", "null", "", ErrTransactionIDRequired},
		{"the argument named twice", "", `{"idempotency_key":"a","idempotency_key":"b"}`, "s1", "7", "", ErrInvalidRequest},
		{"arguments that do not decode", "", `{"idempotency_key":`, "s1", "7", "", ErrInvalidRequest},
		{"arguments that do not decode, the map's id given", "txn_mapped", `{"idempotency_key":`, "s1", "7", "txn_mapped", nil},
	} {
		got, err := ToolTransactionID(c.mapped, json.RawMessage(c.args), c.session, json.RawMessage(c.id))
		if got != c.want || !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
			t.Errorf("%s: %q, %v; want %q, %v", c.name, got, err, c.want, c.err)
		}
	}
}
