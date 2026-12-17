package resourceserver

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/testissuer"
)

func TestReadMCPMessages(t *testing.T) {
	one, err := ReadMCPMessages([]byte(` {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pay_invoice","arguments":{"invoice_id":"INV-1"},"requestState":"s1","_meta":{}}} `))
	if err != nil || one.Batch || len(one.Messages) != 1 {
		t.Fatalf("%+v %v", one, err)
	}
	m := one.Messages[0]
	if string(m.ID) != "7" || m.Method != "tools/call" || m.ToolCall == nil || m.ToolCall.Name != "pay_invoice" ||
		string(m.ToolCall.Arguments) != `{"invoice_id":"INV-1"}` || m.ToolCall.RequestState != "s1" {
		t.Fatalf("%+v %+v", m, m.ToolCall)
	}
	if calls := one.ToolCalls(); len(calls) != 1 || calls[0].ToolCall.Name != "pay_invoice" {
		t.Fatalf("%+v", calls)
	}

	batch, err := ReadMCPMessages([]byte(`[
		{"jsonrpc":"2.0","id":"a","method":"initialize","params":{}},
		{"jsonrpc":"2.0","method":"notifications/initialized"},
		{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file"}},
		{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":null,"requestState":5}},
		{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":7}},
		{"jsonrpc":"2.0","id":5,"method":"tools/call","params":["read_file"]},
		{"jsonrpc":"2.0","id":6,"method":5},
		{"jsonrpc":"2.0","id":7,"result":{}},
		1, "x", null
	]`))
	if err != nil || !batch.Batch || len(batch.Messages) != 8 {
		t.Fatalf("%+v %v", batch, err)
	}
	if batch.Messages[1].ID != nil || batch.Messages[1].Method != "notifications/initialized" {
		t.Fatalf("notification: %+v", batch.Messages[1])
	}
	calls := batch.ToolCalls()
	if len(calls) != 2 || string(calls[0].ID) != "2" || string(calls[0].ToolCall.Arguments) != "{}" ||
		string(calls[1].ToolCall.Arguments) != "{}" || calls[1].ToolCall.RequestState != "" {
		t.Fatalf("calls: %+v", calls)
	}
	if batch.Messages[6].Method != "" || batch.Messages[7].Method != "" {
		t.Fatalf("a method that is not a string, and a response: %+v", batch.Messages[6:])
	}

	// Names are matched exactly; an escaped one is the same name.
	if m, err := ReadMCPMessages([]byte(`{"id":1,"method":"tools/call","params":{"name":"tools\/x"}}`)); err != nil || m.Messages[0].ToolCall.Name != "tools/x" {
		t.Fatalf("%+v %v", m, err)
	}
	// Other members may be named in any case and any number of times.
	if _, err := ReadMCPMessages([]byte(`{"id":1,"method":"tools/call","params":{"name":"x","_meta":1,"_meta":2,"arguments":{"a":1,"A":2}},"JSONRPC":"2.0","jsonrpc":"2.0"}`)); err != nil {
		t.Fatal(err)
	}

	for _, body := range []string{``, `  `, `not json`, `{"id":1`, `"tools/call"`, `5`, `null`} {
		if _, err := ReadMCPMessages([]byte(body)); !errors.Is(err, ErrNotJSONRPC) || errors.Is(err, ErrAmbiguousJSONRPC) {
			t.Fatalf("%q: %v", body, err)
		}
	}
	for _, body := range []string{
		`{"id":1,"method":"tools/call","params":{"name":"write_file"}} x`,
		`{"id":1,"method":"tools/call","params":{"name":"write_file"}}{"id":2}`,
		`[{"id":1,"method":"tools/call","params":{"name":"write_file"}}] 1`,
		`{"id":1,"method":"tools/call","method":"ping","params":{"name":"write_file"}}`,
		`{"id":1,"method":"tools/call","METHOD":"ping","params":{"name":"write_file"}}`,
		`{"id":1,"Method":"tools/call","params":{"name":"write_file"}}`,
		`{"id":1,"method":"tools/call","params":{"name":"write_file"},"Params":{"name":"read_file"}}`,
		`{"id":1,"ID":2,"method":"tools/call","params":{"name":"write_file"}}`,
		`{"id":1,"method":"tools/call","params":{"name":"write_file","Name":"read_file"}}`,
		`{"id":1,"method":"tools/call","params":{"name":"write_file","name":"read_file"}}`,
		`{"id":1,"method":"tools/call","params":{"name":"write_file","arguments":{},"ARGUMENTS":{"a":1}}}`,
		`{"id":1,"method":"tools/call","params":{"name":"write_file","requestState":"a","requeſtState":"b"}}`,
		`{"id":1,"method":"tools/call","params":{"name":"write_file","Key":1,"nAme":"read_file"}}`,
		`[{"id":1,"method":"tools/list"},{"id":2,"method":"tools/call","params":{"Name":"write_file"}}]`,
		"{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"write_\xff\"}}",
	} {
		if _, err := ReadMCPMessages([]byte(body)); !errors.Is(err, ErrAmbiguousJSONRPC) || errors.Is(err, ErrNotJSONRPC) {
			t.Fatalf("%q: %v", body, err)
		}
	}
	// A params a tools/call does not run with is not read.
	if _, err := ReadMCPMessages([]byte(`{"id":1,"method":"tools/list","params":{"cursor":"a","Cursor":"b","name":"x","Name":"y"}}`)); err != nil {
		t.Fatal(err)
	}
}

func TestArgumentsDigest(t *testing.T) {
	empty := "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
	for _, args := range []string{"", "null", "{}", " { } "} {
		if d, err := ArgumentsDigest(json.RawMessage(args)); err != nil || d != empty {
			t.Fatalf("%q: %s %v", args, d, err)
		}
	}
	d, err := ArgumentsDigest(json.RawMessage(`{"path":"src/app.ts","content":"hi"}`))
	if err != nil || d != "sha256:9ce8541564051a5ff6ff293af87d70b179ba97462110a2d338ebf08aa6610ef1" {
		t.Fatalf("%s %v", d, err)
	}
	if same, _ := approval.DigestJSON([]byte(`{"content":"hi","path":"src/app.ts"}`)); same != d {
		t.Fatal("not approval.DigestJSON")
	}
	if _, err := ArgumentsDigest(json.RawMessage(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("a member named twice")
	}
}

func TestCheckMCPHeaders(t *testing.T) {
	read := func(body string) MCPMessage {
		t.Helper()
		m, err := ReadMCPMessages([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		return m.Messages[0]
	}
	call := read(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pay_invoice"}}`)
	header := func(kv ...string) http.Header {
		h := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			h.Add(kv[i], kv[i+1])
		}
		return h
	}
	for _, h := range []http.Header{
		header(),
		header("Mcp-Method", "tools/call"),
		header("Mcp-Method", "tools/call", "Mcp-Name", "pay_invoice"),
		header("mcp-method", "tools/call", "mcp-name", "=?base64?cGF5X2ludm9pY2U=?="),
		// Mcp-Name is compared without Mcp-Method too.
		header("Mcp-Name", "pay_invoice"),
		header("Mcp-Name", "=?base64?cGF5X2ludm9pY2U=?="),
	} {
		if err := CheckMCPHeaders(h, call); err != nil {
			t.Fatalf("%v: %v", h, err)
		}
	}
	// A prompt's name and a resource's URI are their Mcp-Name (SEP-2243),
	// which the MCP server compares; a gate reads neither call.
	for _, c := range []struct {
		h    http.Header
		body string
	}{
		{header("Mcp-Method", "prompts/get", "Mcp-Name", "summary"), `{"id":1,"method":"prompts/get","params":{"name":"summary"}}`},
		{header("Mcp-Name", "summary"), `{"id":1,"method":"prompts/get","params":{"name":"summary"}}`},
		{header("Mcp-Method", "resources/read", "Mcp-Name", "file:///a.txt"), `{"id":1,"method":"resources/read","params":{"uri":"file:///a.txt"}}`},
		{header("Mcp-Method", "tools/list"), `{"id":1,"method":"tools/list"}`},
	} {
		if err := CheckMCPHeaders(c.h, read(c.body)); err != nil {
			t.Fatalf("%v %s: %v", c.h, c.body, err)
		}
	}

	for _, c := range []struct {
		h                         http.Header
		m                         MCPMessage
		name, headerValue, inBody string
		repeated                  bool
	}{
		{header("Mcp-Method", "tools/list"), call, "Mcp-Method", "tools/list", "tools/call", false},
		{header("Mcp-Method", "tools/call", "Mcp-Method", "tools/call"), call, "Mcp-Method", "", "", true},
		{header("Mcp-Method", "tools/call", "Mcp-Name", "read_file"), call, "Mcp-Name", "read_file", "pay_invoice", false},
		{header("Mcp-Method", "tools/call", "Mcp-Name", "=?base64?cmVhZF9maWxl?="), call, "Mcp-Name", "read_file", "pay_invoice", false},
		{header("Mcp-Method", "tools/call", "Mcp-Name", "=?base64?!!?="), call, "Mcp-Name", "=?base64?!!?=", "pay_invoice", false},
		{header("Mcp-Method", "tools/call", "Mcp-Name", "a", "Mcp-Name", "b"), call, "Mcp-Name", "", "", true},
		{header("Mcp-Method", "tools/call", "Mcp-Name", "pay_invoice"), read(`{"id":7,"method":"tools/call","params":{"name":5}}`), "Mcp-Name", "pay_invoice", "", false},
		// Mcp-Name without Mcp-Method, naming another tool than the body's:
		// a gate deciding by one header must not see a call to another.
		{header("Mcp-Name", "read_file"), call, "Mcp-Name", "read_file", "pay_invoice", false},
		{header("Mcp-Name", "=?base64?cmVhZF9maWxl?="), call, "Mcp-Name", "read_file", "pay_invoice", false},
		{header("Mcp-Name", "=?base64?!!?="), call, "Mcp-Name", "=?base64?!!?=", "pay_invoice", false},
		{header("Mcp-Name", "a", "Mcp-Name", "b"), call, "Mcp-Name", "", "", true},
		{header("Mcp-Name", "pay_invoice"), read(`{"id":7,"method":"tools/call","params":{"name":5}}`), "Mcp-Name", "pay_invoice", "", false},
		// Mcp-Name on a method that names nothing disagrees with it, as a
		// wrong Mcp-Method does.
		{header("Mcp-Method", "tools/list", "Mcp-Name", "x"), read(`{"id":7,"method":"tools/list"}`), "Mcp-Name", "x", "", false},
		{header("Mcp-Name", "pay_invoice"), read(`{"id":7,"method":"tools/list"}`), "Mcp-Name", "pay_invoice", "", false},
		{header("Mcp-Name", "=?base64?cGF5X2ludm9pY2U=?="), read(`{"id":7,"method":"initialize","params":{}}`), "Mcp-Name", "pay_invoice", "", false},
		{header("Mcp-Name", "pay_invoice"), read(`{"jsonrpc":"2.0","id":7,"result":{}}`), "Mcp-Name", "pay_invoice", "", false},
		// The method is compared first.
		{header("Mcp-Method", "tools/list", "Mcp-Name", "read_file"), call, "Mcp-Method", "tools/list", "tools/call", false},
	} {
		err := CheckMCPHeaders(c.h, c.m)
		var e *MCPHeaderMismatchError
		if !errors.As(err, &e) || e.Header != c.name || e.HeaderValue != c.headerValue || e.BodyValue != c.inBody || e.Repeated != c.repeated || string(e.ID) != "7" {
			t.Fatalf("%v: %#v", c.h, err)
		}
	}

	e := &MCPHeaderMismatchError{Header: "Mcp-Name", HeaderValue: "read_file", BodyValue: "pay_invoice", ID: json.RawMessage(`"c-1"`)}
	r := e.Response()
	want := `{"error":{"code":-32020,"message":"header mismatch: the Mcp-Name header is \"read_file\", and the body's is \"pay_invoice\""},"id":"c-1","jsonrpc":"2.0"}` + "\n"
	if r.Status != 400 || string(r.Body) != want || r.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if got := ErrorResponse(e); string(got.Body) != want {
		t.Fatalf("ErrorResponse: %s", got.Body)
	}
}

func TestToolErrorResponse(t *testing.T) {
	text := `The tool "pay_invoice" was not run: the agent does not hold the permission.`
	for _, c := range []struct{ id, want string }{
		{`7`, `7`}, {`"c-7"`, `"c-7"`}, {` 7 `, `7`}, {``, `null`}, {`null`, `null`}, {`{oops`, `null`},
	} {
		r := ToolErrorResponse(json.RawMessage(c.id), text)
		want := `{"id":` + c.want + `,"jsonrpc":"2.0","result":{"content":[{"text":"The tool \"pay_invoice\" was not run: the agent does not hold the permission.","type":"text"}],"isError":true}}` + "\n"
		if r.Status != 200 || string(r.Body) != want || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Cache-Control") != "no-store" || len(r.Header) != 2 {
			t.Fatalf("%q: %d %v %s", c.id, r.Status, r.Header, r.Body)
		}
	}
}

// The tool error ToolErrorResponse makes is the one RequireToolScopes
// answers a call waiting for approval with, byte for byte.
func TestToolErrorResponseIsTheMiddlewares(t *testing.T) {
	is := testissuer.New(t)
	h := newApprovalHost(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h))
	token := is.AccessToken(resource, testissuer.Claims{"scope": "files:write", "approval_scopes": []string{"files:write"}})
	p := mustVerify(t, rs, token)

	h.answers = []map[string]any{approvalAnswer("approval_required"), approvalAnswer("approval_required")}
	never := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("reached") })
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":"c-9","method":"tools/call","params":{"name":"write_file","arguments":{"path":"a"}}}`))
	r.Header.Set("Authorization", "Bearer "+token)
	rec := serve(rs.RequireBearer()(rs.RequireToolScopes()(never)), r)

	check, err := rs.CheckToolCall(t.Context(), p, "write_file", json.RawMessage(`{"path":"a"}`))
	if err != nil || check.Approval == nil {
		t.Fatalf("%+v %v", check, err)
	}
	answer := ToolErrorResponse(json.RawMessage(`"c-9"`), check.Approval.ToolResultText())
	if rec.Code != answer.Status || rec.Body.String() != string(answer.Body) ||
		rec.Header().Get("Content-Type") != answer.Header.Get("Content-Type") || rec.Header().Get("Cache-Control") != answer.Header.Get("Cache-Control") {
		t.Fatalf("middleware %d %s\nToolErrorResponse %d %s", rec.Code, rec.Body, answer.Status, answer.Body)
	}
}

func TestErrorResponse(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)
	_, err := rs.VerifyAuthorization(t.Context(), "")
	if r := ErrorResponse(err); r.Status != 401 || !strings.Contains(string(r.Body), `"unauthorized"`) || r.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("%d %v %s", r.Status, r.Header, r.Body)
	}
	appr := &approval.RequiredError{Reason: approval.ReasonRequired, RetryAfter: 5e9}
	if r := ErrorResponse(appr); r.Status != 403 || r.Header.Get("Retry-After") != "5" {
		t.Fatalf("%d %v", r.Status, r.Header)
	}
	_, notJSON := ReadMCPMessages([]byte("nope"))
	if r := ErrorResponse(notJSON); r.Status != 400 || string(r.Body) != `{"error":{"code":-32700,"message":"Parse error: the body is not a JSON-RPC message or batch"},"id":null,"jsonrpc":"2.0"}`+"\n" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	_, ambiguous := ReadMCPMessages([]byte(`{"method":"tools/call","METHOD":"x"}`))
	if r := ErrorResponse(ambiguous); r.Status != 400 || string(r.Body) != `{"error":{"code":-32600,"message":"Invalid Request: the body can be read more than one way"},"id":null,"jsonrpc":"2.0"}`+"\n" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if r := ErrorResponse(ErrKeysUnavailable); r.Status != 503 || string(r.Body) != `{"error":"temporarily_unavailable","error_description":"the token could not be checked just now"}`+"\n" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
}

// A body JSON readers read differently never reaches the MCP server: a
// reader that took "Name" or "METHOD" for the member, or the first message
// of several, would run a call the gate did not check.
func TestRequireToolScopesRefusesAmbiguousBodies(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = toolScopes })
	reached := 0
	mcp := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		reached++
	})
	h := rs.RequireBearer()(rs.RequireToolScopes()(mcp))
	reader := is.AccessToken(resource, testissuer.Claims{"scope": "files:read"})
	post := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+reader)
		return serve(h, r)
	}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{}}} x`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","Name":"read_file"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"ping","params":{"name":"write_file"}}`,
		`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file"}}] 1`,
	} {
		rec := post(body)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"code":-32600`) || reached != 0 {
			t.Fatalf("%s: %d %s, reached %d", body, rec.Code, rec.Body, reached)
		}
	}
	// What no reader runs still passes, for the MCP server to refuse.
	for _, body := range []string{`not json`, `[1,2]`, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`} {
		if rec := post(body); rec.Code != 200 {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if err := rs.AuthorizeToolCalls(t.Context(), mustVerify(t, rs, reader), []byte(`{"method":"tools/call","params":{"name":"read_file","NAME":"write_file"}}`)); !errors.Is(err, ErrAmbiguousJSONRPC) {
		t.Fatal(err)
	}
}
