package transactions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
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
	_, err := RouteCallFor("POST", "/v1/invoices/{id}/pay", map[string]string{"id": "INV-1"}, "a=%zz")
	if caller := (*CallerError)(nil); !errors.Is(err, ErrInvalidRequest) || !errors.As(err, &caller) || caller.Message != "the call's query string does not decode" {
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
		if _, err := RouteCallFor(c.method, c.template, c.params, ""); err == nil || errors.Is(err, ErrInvalidRequest) || errors.As(err, new(*CallerError)) {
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
	const notJSON = "the call's arguments do not decode"
	const notCanonical = "the call's arguments cannot be canonicalized: a member is named twice, a number is out of range, or a string is not UTF-8"
	for name, c := range map[string]struct {
		call Call
		// caller is the *CallerError's Message; "" for the server's.
		caller string
	}{
		"no name":                      {Call{Arguments: map[string]any{"a": 1}}, ""},
		"arguments not JSON":           {Call{Name: "pay_invoice", Arguments: make(chan int)}, ""},
		"a NaN":                        {Call{Name: "pay_invoice", Arguments: map[string]any{"n": math.NaN()}}, ""},
		"a member named twice":         {Call{Name: "pay_invoice", Arguments: json.RawMessage(`{"invoice_id":"INV-1","invoice_id":"INV-2"}`)}, notCanonical},
		"a number JSON can't be":       {Call{Name: "pay_invoice", Arguments: json.RawMessage(`{"n":1e400}`)}, notCanonical},
		"JSON as received, not JSON":   {Call{Name: "pay_invoice", Arguments: json.RawMessage(`{"invoice_id":`)}, notJSON},
		"a body in a map, not JSON":    {Call{Name: "POST /v1/invoices/{id}/pay", Arguments: map[string]any{"body": json.RawMessage(`{"a"`)}}, notJSON},
		"a body in a map, named twice": {Call{Name: "POST /v1/invoices/{id}/pay", Arguments: map[string]any{"body": json.RawMessage(`{"a":1,"a":2}`)}}, notCanonical},
	} {
		d, err := c.call.Digest()
		if !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: %q, %v; want ErrInvalidRequest", name, d, err)
		}
		caller := (*CallerError)(nil)
		if errors.As(err, &caller) != (c.caller != "") || (caller != nil && caller.Message != c.caller) {
			t.Errorf("%s: %v; want the caller's %q", name, err, c.caller)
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
// idempotency_key argument, then {h}:{id}, h the session id's hash.
func TestToolTransactionID(t *testing.T) {
	const s1 = "e8bc163c82eee18733288c7d4ac636db" // SHA-256 of "s1", its first 32 hex characters
	for _, c := range []struct {
		name, mapped, args, session, id, want string
		err                                   error
	}{
		{"the map's wins", "txn_mapped", `{"idempotency_key":"key_1"}`, "s1", "7", "txn_mapped", nil},
		{"the argument", "", `{"invoice_id":"INV-1","idempotency_key":"key_1"}`, "s1", "7", "key_1", nil},
		{"the argument, stateless", "", `{"idempotency_key":"key_1"}`, "", "7", "key_1", nil},
		{"an escaped argument", "", `{"idempotency_key":"k\u0065y"}`, "", "7", "key", nil},
		{"an argument of 128 characters", "", `{"idempotency_key":"` + strings.Repeat("k", 128) + `"}`, "", "7", strings.Repeat("k", 128), nil},
		{"an empty argument is none", "", `{"idempotency_key":""}`, "s1", "7", s1 + ":7", nil},
		{"a number argument is none", "", `{"idempotency_key":42}`, "s1", "7", s1 + ":7", nil},
		{"a null argument is none", "", `{"idempotency_key":null}`, "s1", "7", s1 + ":7", nil},
		{"an object argument is none", "", `{"idempotency_key":{"v":"key_1"}}`, "s1", "7", s1 + ":7", nil},
		{"a nested key is not the argument", "", `{"options":{"idempotency_key":"key_1"}}`, "s1", "7", s1 + ":7", nil},
		{"arguments not an object", "", `["idempotency_key","key_1"]`, "s1", "7", s1 + ":7", nil},
		{"no arguments", "", ``, "s1", "7", s1 + ":7", nil},
		{"a string request id", "", `{}`, "s1", `"c-7"`, s1 + ":c-7", nil},
		{"a number request id as sent", "", `{}`, "s1", "7.0", s1 + ":7.0", nil},
		{"stateless, no argument", "", `{"invoice_id":"INV-1"}`, "", "7", "", ErrTransactionIDRequired},
		{"no request id", "", `{}`, "s1", "", "", ErrTransactionIDRequired},
		{"a null request id", "", `{}`, "s1", "null", "", ErrTransactionIDRequired},
		{"the argument named twice", "", `{"idempotency_key":"a","idempotency_key":"b"}`, "s1", "7", "", ErrInvalidRequest},
		{"arguments that do not decode", "", `{"idempotency_key":`, "s1", "7", "", ErrInvalidRequest},
		{"arguments that do not decode, the map's id given", "txn_mapped", `{"idempotency_key":`, "s1", "7", "txn_mapped", nil},
		{"an argument too long", "", `{"idempotency_key":"` + strings.Repeat("k", 129) + `"}`, "s1", "7", "", ErrInvalidRequest},
		{"an argument not ASCII", "", `{"idempotency_key":"kéy"}`, "s1", "7", "", ErrInvalidRequest},
		{"an argument with a control character", "", `{"idempotency_key":"k\ny"}`, "s1", "7", "", ErrInvalidRequest},
		{"a request id too long for the session's id", "", `{}`, "s1", `"` + strings.Repeat("c", 96) + `"`, "", ErrInvalidRequest},
		{"a request id not ASCII", "", `{}`, "s1", `"c-é"`, "", ErrInvalidRequest},
		{"the map's id is not checked here", strings.Repeat("m", 129), `{}`, "s1", "7", strings.Repeat("m", 129), nil},
	} {
		got, err := ToolTransactionID(c.mapped, json.RawMessage(c.args), c.session, json.RawMessage(c.id))
		if got != c.want || !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
			t.Errorf("%s: %q, %v; want %q, %v", c.name, got, err, c.want, c.err)
		}
		// Each invalid request is the caller's, in words of the SDK's own.
		if errors.Is(err, ErrInvalidRequest) && !errors.Is(err, ErrTransactionIDRequired) {
			if caller := (*CallerError)(nil); !errors.As(err, &caller) || !slices.Contains(toolKeyWords, caller.Message) {
				t.Errorf("%s: %v is not a caller error in the SDK's words", c.name, err)
			}
		}
	}
	// A session's id of 128 characters is taken, 129 is not.
	if got, err := ToolTransactionID("", nil, "s1", json.RawMessage(`"`+strings.Repeat("c", 95)+`"`)); err != nil || len(got) != 128 {
		t.Errorf("a session's id of 128 characters: %d, %v", len(got), err)
	}
}

// toolKeyWords are the words of each caller error ToolTransactionID returns.
var toolKeyWords = []string{
	"the call's transaction id is invalid; call again with an idempotency_key argument of 1 to 128 printable ASCII characters",
	"the call's arguments name idempotency_key twice; call again with it once",
	"the call's arguments do not decode",
}

// pontive-spec 56 §6.2: the session fallback is "{h}:{id}", h the first 32
// lowercase hex characters of the SHA-256 of the session id, whatever its
// length, so agentgateway's 228-character session ids fit the 128
// characters a transaction id may hold.
func TestSessionTransactionID(t *testing.T) {
	// A session id as long as agentgateway's, the decision vectors' own.
	const long = "UnJfiZ2k1AoBhv1y3cY2aX2AkwHa7exQCXHkqk4Kms3u7jbQmYcEcJnQvXbQ0TqBshg3QMsAd7cwbt_kOSeUJCcbvqeORkgIbJYl-j21J07VxlPK2u1OBbCSXzKgtzSzT4dwD4yT819lnCuWD-ZqD3HUBhiTs4MhH-fB7w3atqlDZ5ahx9z0A6WAaTM6FOA1_sXMgQW2qQnSVZxU4Ng8ENbWF-oj0woeArgN"
	if len(long) != 228 {
		t.Fatalf("the long session id is %d characters", len(long))
	}
	for _, c := range []struct {
		name, session, id, want string
		err                     error
	}{
		{"a number id", "s81Hq2", "17", "923eea59b0961ff10b5218f5cebc54a2:17", nil},
		{"a number id as sent", "s81Hq2", "17.0", "923eea59b0961ff10b5218f5cebc54a2:17.0", nil},
		{"a number id, spaces trimmed", "s81Hq2", " 17\n", "923eea59b0961ff10b5218f5cebc54a2:17", nil},
		{"a string id, its value", "s81Hq2", `"c-18"`, "923eea59b0961ff10b5218f5cebc54a2:c-18", nil},
		{"a string id with an escape, its value", "s81Hq2", `"c\u002d18"`, "923eea59b0961ff10b5218f5cebc54a2:c-18", nil},
		{"a string id holding a colon", "s81Hq2", `"a:b"`, "923eea59b0961ff10b5218f5cebc54a2:a:b", nil},
		{"a short session id is hashed too", "s1", "7", "e8bc163c82eee18733288c7d4ac636db:7", nil},
		{"a 228-character session id", long, "17", "242194db950d82097357cf033f91d0cf:17", nil},
		{"no session id", "", "17", "", ErrTransactionIDRequired},
		{"no request id", "s81Hq2", "", "", ErrTransactionIDRequired},
		{"a null request id", "s81Hq2", "null", "", ErrTransactionIDRequired},
		{"a string id that does not decode", "s81Hq2", `"c-18`, "", ErrInvalidRequest},
	} {
		got, err := SessionTransactionID(c.session, json.RawMessage(c.id))
		if got != c.want || !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
			t.Errorf("%s: %q, %v; want %q, %v", c.name, got, err, c.want, c.err)
		}
		if c.err == nil {
			if h, _, _ := strings.Cut(got, ":"); len(h) != 32 || strings.ToLower(h) != h {
				t.Errorf("%s: the hash %q is not 32 lowercase hex characters", c.name, h)
			}
		}
	}
	// A 228-character session's id fits a transaction id's 128 characters.
	if got, _ := SessionTransactionID(long, json.RawMessage("17")); len(got) != 35 {
		t.Errorf("a 228-character session's transaction id is %d characters", len(got))
	}
}
