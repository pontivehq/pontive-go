package transactions

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/golden"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// answerCases are the decisions' errors, each as RequireAndConsume returns it,
// and the calls the SDK finds its caller can fix (callerCases).
func answerCases() []struct {
	name string
	err  error
} {
	actorLimit := json.RawMessage(`{"actor_limit_id":"alim_1","allowance":"500","used":"496","source":"plan",
		"target":{"type":"each","actor_type":"agent"},"measure":{"feature":"ai_credits"}}`)
	metered := json.RawMessage(`{"allowance":"1000","used":"1000"}`)
	busy := &management.APIError{StatusCode: 429, Code: codeConsumeBusy, Message: "busy", Header: http.Header{"Retry-After": {"2.5"}}}
	pending := &approval.RequiredError{
		Reason: approval.ReasonRequired, Action: "invoice_pay", ResourceType: "invoice", ResourceID: "inv_1", RetryAfter: 5 * time.Second,
		Request: &approval.Request{ID: "apr_1", Status: "pending", URL: "https://acme.auth.us.pontive.app/approve?approval_request=apr_1",
			ExpiresAt: time.Date(2026, 12, 9, 5, 10, 0, 0, time.UTC), RetryAfter: 5 * time.Second},
	}
	cases := []struct {
		name string
		err  error
	}{
		{"a scope missing", insufficientScope([]string{"invoices:read", "invoices:pay"}, []string{"invoices:pay"})},
		{"no transaction id", ErrTransactionIDRequired},
		{"approval required", &ApprovalRequiredError{RequiredError: pending}},
		{"approval denied", &ApprovalRequiredError{RequiredError: &approval.RequiredError{Reason: approval.ReasonDenied, Action: "invoice_pay"}}},
		{"approval queue full", &ApprovalRequiredError{RequiredError: &approval.RequiredError{Reason: approval.ReasonQueueFull, RetryAfter: 30 * time.Second}}},
		{"not permitted", &AuthorizationRefusedError{Reason: management.ReasonNotPermitted, Permission: "invoice_pay"}},
		{"not permitted, the subject side", &AuthorizationRefusedError{Reason: management.ReasonNotPermitted, RefusedSide: "subject"}},
		{"not permitted, the actor side", &AuthorizationRefusedError{Reason: management.ReasonNotPermitted, RefusedSide: "actor"}},
		{"not permitted, both sides", &AuthorizationRefusedError{Reason: management.ReasonNotPermitted, RefusedSide: "both"}},
		{"delegation inactive", &AuthorizationRefusedError{Reason: management.ReasonDelegationInactive}},
		{"outside the organization", &AuthorizationRefusedError{Reason: management.ReasonOutsideOrganization}},
		{"an unknown authorization reason", &AuthorizationRefusedError{Reason: "something_new"}},
		{"an actor limit", &EntitlementRefusedError{Reason: management.ReasonActorLimitReached, Feature: "ai_credits", Limit: actorLimit}},
		{"an allowance used up", &EntitlementRefusedError{Reason: management.ReasonAllowanceExhausted, Feature: "ai_credits", Limit: metered}},
		{"an allowance used up, no limit", &EntitlementRefusedError{Reason: management.ReasonAllowanceExhausted, Feature: "ai_credits"}},
		{"a balance used up", &EntitlementRefusedError{Reason: management.ReasonBalanceExhausted, Feature: "ai_credits", Limit: json.RawMessage("null")}},
		{"a budget reached", &EntitlementRefusedError{Reason: management.ReasonBudgetReached, Feature: "ai_credits"}},
		{"not entitled", &EntitlementRefusedError{Reason: management.ReasonNotEntitled, Feature: "ai_credits"}},
		{"access restricted", &EntitlementRefusedError{Reason: management.ReasonAccessRestricted, Feature: "ai_credits"}},
		{"authorization unavailable", &UnavailableError{Half: HalfAuthorization, Err: errors.New("503")}},
		{"entitlement unavailable", &UnavailableError{Half: HalfEntitlement, Feature: "ai_credits", Err: errors.New("503")}},
		{"no Customer", fmt.Errorf("%w: no organization", ErrCustomerUnresolved)},
		{"consume_busy after the retries", busy},
		{"consume_busy with no Retry-After", &management.APIError{StatusCode: 429, Code: codeConsumeBusy}},
		{"Pontive refused the token", &management.APIError{StatusCode: 400, Code: codeInvalidToken, Message: "expired"}},
		{"a transaction id reused for another call", &management.APIError{StatusCode: 422, Code: management.CodeIdempotencyKeyReused, Message: "the call_digest differs"}},
		{"a transaction id replayed too often", &management.APIError{StatusCode: 422, Code: management.CodeIdempotencyKeyExhausted, Message: "past its third replay"}},
		{"an invalid request", fmt.Errorf("%w: Permission is required", ErrInvalidRequest)},
		{"anything else", errors.New("boom")},
	}
	for _, c := range callerCases() {
		cases = append(cases, struct {
			name string
			err  error
		}{"the caller's: " + c.name, c.err})
	}
	return cases
}

// TestAnswersGolden holds every answer WriteError and the middleware write,
// and every tool error's words, to testdata/answers.golden, byte for byte.
func TestAnswersGolden(t *testing.T) {
	var g golden.Recorder
	for _, c := range answerCases() {
		rec := httptest.NewRecorder()
		WriteError(rec, c.err)
		g.AddRecorded("WriteError, "+c.name, rec)
		g.AddText("ToolResultText, "+c.name, ToolResultText("pay_invoice", c.err))
	}
	g.AddText("ToolResultText, a bearer error", ToolResultText("pay_invoice", &resourceserver.BearerError{Status: 403, Code: resourceserver.CodeInsufficientScope, Description: "no scope of this API lists the tool"}))

	d := newTestClient(t, newFakeAPI(), nil)
	build := func(*http.Request) (ConsumeRequest, error) { return ConsumeRequest{}, errors.New("no invoice id") }
	never := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("reached") })
	rec := httptest.NewRecorder()
	d.ConsumeMiddleware(build)(never).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pay", nil))
	g.AddRecorded("ConsumeMiddleware, no principal", rec)
	rec = httptest.NewRecorder()
	d.ConsumeMiddleware(build)(never).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pay", nil).WithContext(resourceserver.WithPrincipal(t.Context(), alice)))
	g.AddRecorded("ConsumeMiddleware, the request cannot be built", rec)
	fixable := func(*http.Request) (ConsumeRequest, error) {
		return ConsumeRequest{}, &CallerError{Message: "call again with an invoice_id argument", Err: errors.New("no invoice id")}
	}
	rec = httptest.NewRecorder()
	d.ConsumeMiddleware(fixable)(never).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pay", nil).WithContext(resourceserver.WithPrincipal(t.Context(), alice)))
	g.AddRecorded("ConsumeMiddleware, the request cannot be built, the caller's to fix", rec)
	built := func(*http.Request) (ConsumeRequest, error) { return ConsumeRequest{Permission: "invoice_pay"}, nil }
	rec = httptest.NewRecorder()
	d.ConsumeMiddleware(built)(never).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pay", nil).WithContext(resourceserver.WithPrincipal(t.Context(), alice)))
	g.AddRecorded("ConsumeMiddleware, a route no ServeMux pattern matched and no Call", rec)
	mux := http.NewServeMux()
	mux.Handle("POST /invoices/{id}/pay", d.ConsumeMiddleware(built)(never))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/invoices/inv_1/pay?a=%zz", nil).WithContext(resourceserver.WithPrincipal(t.Context(), alice)))
	g.AddRecorded("ConsumeMiddleware, a query that does not decode", rec)

	g.Check(t, "answers.golden")
}

// ErrorResponse is WriteError's answer as data, and each refusal's Response
// its own part of it.
func TestErrorResponse(t *testing.T) {
	for _, c := range answerCases() {
		r := ErrorResponse(c.err)
		rec := httptest.NewRecorder()
		WriteError(rec, c.err)
		if rec.Code != r.Status || rec.Body.String() != string(r.Body) || len(rec.Result().Header) != len(r.Header) {
			t.Fatalf("%s: %d %v %s\nwritten: %d %v %s", c.name, r.Status, r.Header, r.Body, rec.Code, rec.Result().Header, rec.Body)
		}
		for name, values := range r.Header {
			if got := rec.Result().Header.Values(name); len(got) != len(values) || got[0] != values[0] {
				t.Fatalf("%s: %s is %v, written %v", c.name, name, values, got)
			}
		}
	}

	refused := &AuthorizationRefusedError{Reason: management.ReasonDelegationInactive}
	if r := refused.Response(); r.Status != 403 || r.Header.Get("WWW-Authenticate") != `Bearer error="insufficient_permission"` ||
		string(r.Body) != `{"error":"insufficient_permission","error_description":"the user's delegation to the agent is no longer active"}`+"\n" {
		t.Fatalf("%d %v %s", r.Status, r.Header, r.Body)
	}
	limit := &EntitlementRefusedError{Reason: management.ReasonNotEntitled, Feature: "ai_credits"}
	if r := limit.Response(); r.Status != 402 || string(r.Body) != `{"error":{"code":"not_entitled","limit":null,"message":"the plan does not include ai_credits"}}`+"\n" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	down := &UnavailableError{Half: HalfEntitlement}
	if r := down.Response(); r.Status != 503 || !strings.Contains(string(r.Body), `"entitlement_unavailable"`) {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	busy := ErrorResponse(&management.APIError{StatusCode: 429, Code: codeConsumeBusy, Header: http.Header{"Retry-After": {"2.5"}}})
	if busy.Status != 429 || busy.Header.Get("Retry-After") != "3" {
		t.Fatalf("%d %v", busy.Status, busy.Header)
	}
}
