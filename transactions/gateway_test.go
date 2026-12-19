package transactions

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/pontivehq/pontive-go/internal/golden"
	"github.com/pontivehq/pontive-go/management"
)

// gatewayCases are the errors GatewayErrorResponse answers otherwise than
// ErrorResponse: an invalid request that is not a *CallerError, which a
// gateway built from the call, and no answer from Pontive. A *CallerError
// is answered alike by both (answerCases).
func gatewayCases() []struct {
	name string
	err  error
} {
	cases := []struct {
		name string
		err  error
	}{
		{"an invalid request", fmt.Errorf("%w: Permission is required", ErrInvalidRequest)},
		{"Pontive unreachable", &management.ConnectionError{Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}}},
		{"a transport's own error", &url.Error{Op: "Post", URL: "https://authz.us.pontive.com/v1/transactions/authorize", Err: &net.DNSError{Err: "no such host", IsNotFound: true}}},
		{"the deadline", fmt.Errorf("pontive: %w", context.DeadlineExceeded)},
		{"canceled", context.Canceled},
		{"a 500", &management.APIError{StatusCode: 500, Code: "internal", Message: "boom"}},
		{"a 502", &management.APIError{StatusCode: 502, Message: "bad gateway"}},
		{"the key refused", &management.APIError{StatusCode: 401, Code: "unauthorized", Message: "the secret key is revoked"}},
		{"the key without the decision role", &management.APIError{StatusCode: 403, Code: "forbidden", Message: "missing sys:billing:check"}},
		{"a request Pontive refused as malformed", &management.APIError{StatusCode: 422, Code: "field_invalid_format", Message: "call_digest"}},
		{"a route not found", &management.APIError{StatusCode: 404, Code: "route_not_found"}},
		{"anything else", errors.New("boom")},
	}
	for _, c := range serverCases() {
		cases = append(cases, struct {
			name string
			err  error
		}{"the server's invalid request: " + c.name, c.err})
	}
	return cases
}

// TestGatewayAnswersGolden holds every answer GatewayErrorResponse and
// GatewayToolResultText give otherwise than ErrorResponse and
// ToolResultText to testdata/gateway-answers.golden, byte for byte.
func TestGatewayAnswersGolden(t *testing.T) {
	var g golden.Recorder
	for _, c := range gatewayCases() {
		r := GatewayErrorResponse(c.err)
		g.Add("GatewayErrorResponse, "+c.name, r.Status, r.Header, r.Body)
		g.AddText("GatewayToolResultText, "+c.name, GatewayToolResultText("pay_invoice", c.err))
	}
	g.Check(t, "gateway-answers.golden")
}

// Every refusal is answered by the gateway's functions exactly as by
// ErrorResponse and ToolResultText, a *CallerError among them; only an
// invalid request that is not one differs among the errors a decision
// answers.
func TestGatewayAnswersRefusalsAsErrorResponse(t *testing.T) {
	for _, c := range answerCases() {
		want, got := ErrorResponse(c.err), GatewayErrorResponse(c.err)
		same := want.Status == got.Status && string(want.Body) == string(got.Body) && fmt.Sprint(want.Header) == fmt.Sprint(got.Header)
		sameText := ToolResultText("pay_invoice", c.err) == GatewayToolResultText("pay_invoice", c.err)
		if c.name == "an invalid request" {
			if same || sameText || got.Status != http.StatusBadRequest {
				t.Errorf("%s: answered as ErrorResponse does: %d %s", c.name, got.Status, got.Body)
			}
			continue
		}
		if !same || !sameText {
			t.Errorf("%s: %d %v %s\nErrorResponse: %d %v %s", c.name, got.Status, got.Header, got.Body, want.Status, want.Header, want.Body)
		}
	}
}

// The words of the two answers that differ.
func TestGatewayAnswers(t *testing.T) {
	invalid := fmt.Errorf("%w: Permission is required", ErrInvalidRequest)
	if r := GatewayErrorResponse(invalid); r.Status != http.StatusBadRequest ||
		string(r.Body) != `{"error":{"code":"invalid_request","message":"The call could not be decided as sent."}}`+"\n" {
		t.Fatalf("invalid: %d %s", r.Status, r.Body)
	}
	if text := GatewayToolResultText("pay_invoice", invalid); text != `The tool "pay_invoice" was not run: it could not be decided as sent.` {
		t.Fatalf("invalid: %s", text)
	}
	// The same words whatever the error says: its text is never the
	// caller's.
	worded := fmt.Errorf("%w: secret detail from inside the gateway", ErrInvalidRequest)
	if r := GatewayErrorResponse(worded); string(r.Body) != string(GatewayErrorResponse(invalid).Body) ||
		strings.Contains(string(r.Body), "secret detail") {
		t.Fatalf("invalid, worded: %s", r.Body)
	}
	if text := GatewayToolResultText("pay_invoice", worded); text != GatewayToolResultText("pay_invoice", invalid) {
		t.Fatalf("invalid, worded: %s", text)
	}
	// A call its caller can fix says what to change, as ErrorResponse
	// says it.
	tooLong := checkTransactionID("tx\n1")
	if r := GatewayErrorResponse(tooLong); r.Status != http.StatusBadRequest || string(r.Body) != string(ErrorResponse(tooLong).Body) ||
		string(r.Body) != `{"error":{"code":"invalid_request","message":"the call's transaction id is not 1 to 128 printable ASCII characters"}}`+"\n" {
		t.Fatalf("a caller error: %d %s", r.Status, r.Body)
	}
	if text := GatewayToolResultText("pay_invoice", tooLong); text != ToolResultText("pay_invoice", tooLong) ||
		text != `The tool "pay_invoice" was not run: it could not be decided: the call's transaction id is not 1 to 128 printable ASCII characters.` {
		t.Fatalf("a caller error: %s", text)
	}
	// No transaction id keeps its own code.
	if r := GatewayErrorResponse(ErrTransactionIDRequired); r.Status != http.StatusBadRequest || ErrorResponse(ErrTransactionIDRequired).Status != r.Status ||
		string(r.Body) != string(ErrorResponse(ErrTransactionIDRequired).Body) {
		t.Fatalf("transaction_id_required: %d %s", r.Status, r.Body)
	}
	down := &management.ConnectionError{Err: errors.New("connection refused")}
	want := (&UnavailableError{Half: HalfAuthorization}).Response()
	if r := GatewayErrorResponse(down); r.Status != http.StatusServiceUnavailable || string(r.Body) != string(want.Body) {
		t.Fatalf("unanswered: %d %s", r.Status, r.Body)
	}
	if text := GatewayToolResultText("pay_invoice", down); text != `The tool "pay_invoice" was not run: Pontive could not authorize it right now (authorization_unavailable).` {
		t.Fatalf("unanswered: %s", text)
	}
}
