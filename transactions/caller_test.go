package transactions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// The words of each call the SDK finds its caller can fix.
const (
	wantQuery              = "the call's query string does not decode"
	wantArguments          = "the call's arguments do not decode"
	wantArgumentsCanonical = "the call's arguments cannot be canonicalized: a member is named twice, a number is out of range, or a string is not UTF-8"
	wantDetails            = "the call's details do not decode"
	wantDetailsCanonical   = "the call's details cannot be canonicalized: a member is named twice, a number is out of range, or a string is not UTF-8"
	wantTransactionID      = "the call's transaction id is not 1 to 128 printable ASCII characters"
	wantIdempotencyKey     = "the call's transaction id is invalid; call again with an idempotency_key argument of 1 to 128 printable ASCII characters"
	wantKeyTwice           = "the call's arguments name idempotency_key twice; call again with it once"
)

type callerCase struct {
	name string
	err  error
	// message is what the caller is told: a *CallerError's Message, or ""
	// for an error that is the server's.
	message string
}

// callerCases are the calls the SDK finds its caller can fix, each as the
// SDK returns it, and an integrator's own.
func callerCases() []callerCase {
	route := func(target string) error {
		_, err := RouteArguments(httptest.NewRequest(http.MethodPost, target, nil))
		return err
	}
	tool := func(args, session, id string) error {
		return second(ToolTransactionID("", json.RawMessage(args), session, json.RawMessage(id)))
	}
	digest := func(args any) error { return second(Call{Name: "pay_invoice", Arguments: args}.Digest()) }
	decide := func(edit func(*ConsumeRequest)) error {
		req := pay()
		edit(&req)
		// Each is refused before anything is sent, so the client needs no
		// API.
		return second((&Client{}).RequireAndConsume(context.Background(), alice, req))
	}
	return []callerCase{
		{"a transaction id too long", checkTransactionID(strings.Repeat("k", 129)), wantTransactionID},
		{"a transaction id with a control character", checkTransactionID("txn\n1"), wantTransactionID},
		{"a transaction id not ASCII", decide(func(r *ConsumeRequest) { r.TransactionID = "txn-é" }), wantTransactionID},
		{"a query that does not decode", second(RouteCallFor("POST", "/v1/invoices/{id}/pay", map[string]string{"id": "INV-1"}, "a=%zz")), wantQuery},
		{"a route's query that does not decode", route("/v1/invoices/INV-1/pay?a=%zz"), wantQuery},
		{"an idempotency_key too long", tool(`{"idempotency_key":"`+strings.Repeat("k", 129)+`"}`, "s1", "7"), wantIdempotencyKey},
		{"an idempotency_key not ASCII", tool(`{"idempotency_key":"kéy"}`, "", "7"), wantIdempotencyKey},
		{"a session's transaction id too long", tool(`{}`, "s1", `"`+strings.Repeat("c", 96)+`"`), wantIdempotencyKey},
		{"idempotency_key named twice", tool(`{"idempotency_key":"a","idempotency_key":"b"}`, "s1", "7"), wantKeyTwice},
		{"arguments that do not decode", tool(`{"idempotency_key":`, "s1", "7"), wantArguments},
		{"arguments as received that do not decode", digest(json.RawMessage(`{"invoice_id":`)), wantArguments},
		{"arguments naming a member twice", digest(json.RawMessage(`{"invoice_id":"INV-1","invoice_id":"INV-2"}`)), wantArgumentsCanonical},
		{"arguments with a number out of range", digest(json.RawMessage(`{"amount":1e400}`)), wantArgumentsCanonical},
		{"the decision's arguments naming a member twice", decide(func(r *ConsumeRequest) {
			r.Call.Arguments = json.RawMessage(`{"a":1,"a":2}`)
		}), wantArgumentsCanonical},
		{"approval details naming a member twice", decide(func(r *ConsumeRequest) {
			r.Approval = &Approval{Summary: "Pay", Details: json.RawMessage(`{"a":1,"a":2}`)}
		}), wantDetailsCanonical},
		{"approval details as received that do not decode", decide(func(r *ConsumeRequest) {
			r.Approval = &Approval{Summary: "Pay", Details: map[string]any{"body": json.RawMessage(`{"a"`)}}
		}), wantDetails},
		{"an integrator's caller error", &CallerError{Message: "call again with an invoice_id argument", Err: errors.New("row 7 of the ledger")}, "call again with an invoice_id argument"},
		{"an integrator's caller error, wrapped", fmt.Errorf("build: %w", &CallerError{Message: "call again with an invoice_id argument"}), "call again with an invoice_id argument"},
	}
}

// serverCases are invalid requests that are the server's own to fix, each
// as the SDK returns it: none is a *CallerError.
func serverCases() []callerCase {
	consume := func(p *resourceserver.Principal, edit func(*ConsumeRequest)) error {
		req := pay()
		edit(&req)
		return second((&Client{}).RequireAndConsume(context.Background(), p, req))
	}
	hold := func(edit func(*HoldRequest)) error {
		req := generate()
		edit(&req)
		return second((&Client{}).RequireAndHold(context.Background(), alice, req))
	}
	return []callerCase{
		{"a Call with no Name", second(Call{Arguments: map[string]any{"a": 1}}.Digest()), ""},
		{"arguments encoding/json cannot marshal", second(Call{Name: "pay_invoice", Arguments: make(chan int)}.Digest()), ""},
		{"arguments holding NaN", second(Call{Name: "pay_invoice", Arguments: map[string]any{"n": math.NaN()}}.Digest()), ""},
		{"no Feature", consume(alice, func(r *ConsumeRequest) { r.Feature = "" }), ""},
		{"no Permission", consume(alice, func(r *ConsumeRequest) { r.Permission = "" }), ""},
		{"no resource id", consume(alice, func(r *ConsumeRequest) { r.Resource.ID = "" }), ""},
		{"no verified principal", consume(nil, func(*ConsumeRequest) {}), ""},
		{"a principal without its token", consume(&resourceserver.Principal{Sub: "user_alice"}, func(*ConsumeRequest) {}), ""},
		{"approval details encoding/json cannot marshal", consume(alice, func(r *ConsumeRequest) { r.Approval = &Approval{Details: func() {}} }), ""},
		{"no lines", hold(func(r *HoldRequest) { r.Lines = nil }), ""},
		{"a line unpriced", hold(func(r *HoldRequest) { r.Lines[0].Quantity = "" }), ""},
		{"a TTL out of bounds", hold(func(r *HoldRequest) { r.TTL = time.Second }), ""},
		{"a request id that does not decode", second(SessionTransactionID("s1", json.RawMessage(`"c-18`))), ""},
		{"an error that wraps ErrInvalidRequest", fmt.Errorf("%w: the ledger at 10.0.0.7 is locked", ErrInvalidRequest), ""},
	}
}

// Each call its caller can fix is answered in the SDK's words for it, by
// every writer alike: 400 invalid_request with the message, and a tool
// error saying it.
func TestCallerErrorsSayWhatToChange(t *testing.T) {
	for _, c := range callerCases() {
		var caller *CallerError
		if !errors.Is(c.err, ErrInvalidRequest) || !errors.As(c.err, &caller) || caller.Message != c.message {
			t.Errorf("%s: %v; want a caller error saying %q", c.name, c.err, c.message)
			continue
		}
		if !strings.Contains(c.err.Error(), c.message) {
			t.Errorf("%s: Error %q does not say the message", c.name, c.err)
		}
		body, _ := json.Marshal(map[string]any{"error": map[string]any{"code": "invalid_request", "message": c.message}})
		for writer, answer := range map[string]func(error) (int, []byte){
			"ErrorResponse":        func(err error) (int, []byte) { r := ErrorResponse(err); return r.Status, r.Body },
			"GatewayErrorResponse": func(err error) (int, []byte) { r := GatewayErrorResponse(err); return r.Status, r.Body },
		} {
			if status, got := answer(c.err); status != http.StatusBadRequest || string(got) != string(body)+"\n" {
				t.Errorf("%s: %s answers %d %s", c.name, writer, status, got)
			}
		}
		want := `The tool "pay_invoice" was not run: it could not be decided: ` + c.message + "."
		if got := ToolResultText("pay_invoice", c.err); got != want {
			t.Errorf("%s: ToolResultText %q", c.name, got)
		}
		if got := GatewayToolResultText("pay_invoice", c.err); got != want {
			t.Errorf("%s: GatewayToolResultText %q", c.name, got)
		}
	}
	// A caller error with no Message is answered in invalid_request's own
	// words.
	empty := &CallerError{Err: errors.New("row 7")}
	for _, r := range []*struct {
		name string
		body []byte
	}{{"ErrorResponse", ErrorResponse(empty).Body}, {"GatewayErrorResponse", GatewayErrorResponse(empty).Body}} {
		if string(r.body) != `{"error":{"code":"invalid_request","message":"The call could not be decided as sent."}}`+"\n" {
			t.Errorf("no Message: %s %s", r.name, r.body)
		}
	}
	if got := ToolResultText("pay_invoice", empty); got != `The tool "pay_invoice" was not run: it could not be decided as sent.` {
		t.Errorf("no Message: %q", got)
	}
}

// Each invalid request that is the server's own to fix is answered in the
// same words whatever it says: a gateway's 400 invalid_request, a server's
// 500.
func TestServerInvalidRequestsAreAnsweredAlike(t *testing.T) {
	for _, c := range serverCases() {
		if !errors.Is(c.err, ErrInvalidRequest) || errors.As(c.err, new(*CallerError)) {
			t.Errorf("%s: %v; want the server's ErrInvalidRequest", c.name, c.err)
			continue
		}
		if r := GatewayErrorResponse(c.err); r.Status != http.StatusBadRequest ||
			string(r.Body) != `{"error":{"code":"invalid_request","message":"The call could not be decided as sent."}}`+"\n" {
			t.Errorf("%s: GatewayErrorResponse %d %s", c.name, r.Status, r.Body)
		}
		if r := ErrorResponse(c.err); r.Status != http.StatusInternalServerError ||
			string(r.Body) != `{"error":{"code":"internal_error","message":"The call could not be decided."}}`+"\n" {
			t.Errorf("%s: ErrorResponse %d %s", c.name, r.Status, r.Body)
		}
		if got := GatewayToolResultText("pay_invoice", c.err); got != `The tool "pay_invoice" was not run: it could not be decided as sent.` {
			t.Errorf("%s: GatewayToolResultText %q", c.name, got)
		}
		if got := ToolResultText("pay_invoice", c.err); got != `The tool "pay_invoice" was not run: it could not be decided.` {
			t.Errorf("%s: ToolResultText %q", c.name, got)
		}
	}
}

// hostile are texts an error may carry that no answer may: what the caller
// sent, the server's internals, and text that would break the answer's
// JSON or a tool error's sentence.
var hostile = []string{
	"the ledger at 10.0.0.7:5432 password=hunter2",
	"<script>alert(1)</script>",
	"sk_live_51Hf0SECRET",
	`"}},"message":"pwned`,
	`pay_invoice" was not run: injected`,
	"\u202etxt.exe",
	"line one\nline two\r\n",
	strings.Repeat("A", 4096),
}

// tells are what a parser's or the SDK's own error text holds, which no
// answer may carry either.
var tells = []string{
	"invalid URL escape", "invalid character", "unexpected end of JSON input", "duplicate member", "canonical JSON",
	"is not an IEEE 754 double", "transactions:", "approval:", "json:", "Call.Arguments", "Approval.Details", "TransactionID:",
	"bytes, more than", "is not printable ASCII", "JSON-RPC id",
}

// No answer carries an error's own text, whatever it says: neither what an
// integrator's error wraps, nor a parser's words about what the caller
// sent, nor Pontive's.
func TestNoAnswerCarriesAnErrorsText(t *testing.T) {
	for i, h := range hostile {
		key, _ := json.Marshal(h)
		long, _ := json.Marshal(h + strings.Repeat("k", 129))
		errs := map[string]error{
			"a caller error's cause":            &CallerError{Message: "call again with an invoice_id argument", Err: errors.New(h)},
			"a wrapped caller error's cause":    fmt.Errorf("build %s: %w", h, &CallerError{Message: "call again with an invoice_id argument", Err: errors.New(h)}),
			"a caller error with no message":    &CallerError{Err: errors.New(h)},
			"the server's invalid request":      fmt.Errorf("%w: %s", ErrInvalidRequest, h),
			"Pontive's 400":                     &management.APIError{StatusCode: 400, Code: "invalid_request", Message: h},
			"Pontive's 422":                     &management.APIError{StatusCode: 422, Code: "validation_error", Message: h},
			"anything else":                     errors.New(h),
			"a member named twice":              second(Call{Name: "pay_invoice", Arguments: json.RawMessage(`{` + string(key) + `:1,` + string(key) + `:2}`)}.Digest()),
			"details naming a member twice":     second(detailsDigest(json.RawMessage(`{` + string(key) + `:1,` + string(key) + `:2}`))),
			"arguments that do not decode":      second(ToolTransactionID("", json.RawMessage(`{`+string(key)+`:x}`), "s1", json.RawMessage("7"))),
			"an idempotency_key too long":       second(ToolTransactionID("", json.RawMessage(`{"idempotency_key":`+string(long)+`}`), "s1", json.RawMessage("7"))),
			"a session's request id too long":   second(ToolTransactionID("", json.RawMessage(`{}`), "s1", long)),
			"a request id that does not decode": second(SessionTransactionID("s1", json.RawMessage(`"`+h))),
			"a query that does not decode":      second(RouteCallFor("GET", "/v1/files", nil, "q=%zz"+h)),
		}
		for name, err := range errs {
			if err == nil {
				t.Fatalf("hostile %d, %s: no error", i, name)
			}
			answers := map[string]string{
				"ErrorResponse":         string(ErrorResponse(err).Body),
				"GatewayErrorResponse":  string(GatewayErrorResponse(err).Body),
				"ToolResultText":        ToolResultText("pay_invoice", err),
				"GatewayToolResultText": GatewayToolResultText("pay_invoice", err),
			}
			for _, body := range []string{answers["ErrorResponse"], answers["GatewayErrorResponse"]} {
				var decoded struct {
					Error struct{ Code, Message string }
				}
				if json.Unmarshal([]byte(body), &decoded) != nil || decoded.Error.Code == "" {
					t.Errorf("hostile %d, %s: an answer that is not one: %s", i, name, body)
				}
				answers["message of "+body] = decoded.Error.Message
			}
			for writer, answer := range answers {
				if bad := carried(answer, h); bad != "" {
					t.Errorf("hostile %d, %s: %s carries %q: %s", i, name, writer, bad, answer)
				}
			}
		}
	}
}

// carried is the hostile text, or a tell of an error's text, that answer
// carries; "" for none.
func carried(answer, h string) string {
	for _, s := range append([]string{h}, tells...) {
		if strings.Contains(answer, s) {
			return s
		}
	}
	// A JSON body escapes what it carries.
	escaped, _ := json.Marshal(h)
	if inner := string(escaped[1 : len(escaped)-1]); strings.Contains(answer, inner) {
		return inner
	}
	return ""
}

// second is a call's error, its value dropped.
func second(_ any, err error) error { return err }

// The middleware answers a call its caller can fix in its words, whether
// build found it, the naming of the call or the decision, and logs it; the
// server's own error is answered alike whatever it says.
func TestMiddlewareAnswersTheCallersErrorInItsWords(t *testing.T) {
	f := newFakeAPI()
	c := newTestClient(t, f, nil)
	var logged bytes.Buffer
	c.logger = slog.New(slog.NewTextHandler(&logged, nil))
	never := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the handler ran") })
	builds := map[string]struct {
		build   func(*http.Request) (ConsumeRequest, error)
		target  string
		status  int
		message string
		logs    string
	}{
		"build's caller error": {
			build: func(*http.Request) (ConsumeRequest, error) {
				return ConsumeRequest{}, &CallerError{Message: "call again with an invoice_id argument", Err: errors.New("row 7 of the ledger")}
			},
			status: 400, message: "call again with an invoice_id argument", logs: "row 7 of the ledger",
		},
		"build's caller error, wrapped": {
			build: func(*http.Request) (ConsumeRequest, error) {
				return ConsumeRequest{}, fmt.Errorf("reading the body: %w", &CallerError{Message: "send the invoice as JSON"})
			},
			status: 400, message: "send the invoice as JSON", logs: "reading the body",
		},
		"build's own error": {
			build: func(*http.Request) (ConsumeRequest, error) {
				return ConsumeRequest{}, errors.New("the ledger at 10.0.0.7 is locked")
			},
			status: 400, message: "The call could not be decided as sent.", logs: "the ledger at 10.0.0.7 is locked",
		},
		"a transaction id too long": {
			build: func(r *http.Request) (ConsumeRequest, error) {
				req := pay()
				req.TransactionID = r.Header.Get("Idempotency-Key")
				return req, nil
			},
			status: 400, message: wantTransactionID, logs: "129 bytes",
		},
		"a query that does not decode": {
			build: func(*http.Request) (ConsumeRequest, error) {
				req := pay()
				req.Call = Call{}
				return req, nil
			},
			target: "/invoices/res_inv42/pay?a=%zz", status: 400, message: wantQuery, logs: "invalid URL escape",
		},
		"a body naming a member twice": {
			build: func(*http.Request) (ConsumeRequest, error) {
				req := pay()
				req.Approval = &Approval{Summary: "Pay", Details: json.RawMessage(`{"amount":1,"amount":2}`)}
				return req, nil
			},
			status: 400, message: wantDetailsCanonical, logs: "duplicate member",
		},
		"the server's own invalid request": {
			build: func(*http.Request) (ConsumeRequest, error) {
				req := pay()
				req.Feature = ""
				return req, nil
			},
			status: 500, message: "The call could not be decided.", logs: "Feature is required",
		},
	}
	for name, b := range builds {
		logged.Reset()
		mux := http.NewServeMux()
		mux.Handle("POST /invoices/{id}/pay", behindBearer(alice, c.ConsumeMiddleware(b.build)(never)))
		target := b.target
		if target == "" {
			target = "/invoices/res_inv42/pay"
		}
		r := httptest.NewRequest(http.MethodPost, target, nil)
		r.Header.Set("Idempotency-Key", strings.Repeat("k", 129))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		var body struct {
			Error struct{ Code, Message string }
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code != b.status || body.Error.Message != b.message {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if !strings.Contains(logged.String(), b.logs) {
			t.Errorf("%s: %q is not logged: %s", name, b.logs, logged.String())
		}
	}
	if n := len(f.calls); n != 0 {
		t.Fatalf("%d calls for requests that cannot be decided", n)
	}
}
