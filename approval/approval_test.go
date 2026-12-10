package approval

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRequiredError(t *testing.T) {
	e := &RequiredError{
		Reason: ReasonRequired, Action: "invoice_pay", RetryAfter: 5 * time.Second,
		Request: &Request{ID: "apr_1", Status: "pending", URL: "https://auth.acme.com/approve?approval_request=apr_1", RetryAfter: 5 * time.Second},
	}
	wrapped := fmt.Errorf("paying: %w", e)
	var got *RequiredError
	if !errors.As(wrapped, &got) || got.RequestID() != "apr_1" || got.URL() == "" || got.RetryAfter != 5*time.Second {
		t.Fatalf("As: %+v", got)
	}
	if !errors.Is(wrapped, ErrRequired) || errors.Is(wrapped, ErrDenied) {
		t.Fatal("Is")
	}
	if !strings.Contains(e.Error(), "approval_required") || !strings.Contains(e.Error(), "apr_1") {
		t.Fatal(e.Error())
	}

	rec := httptest.NewRecorder()
	e.WriteResponse(rec)
	var body struct {
		Error map[string]any `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != 403 || rec.Header().Get("Retry-After") != "5" || body.Error["code"] != "approval_required" ||
		body.Error["approval_request_id"] != "apr_1" || body.Error["approval_url"] != e.Request.URL || body.Error["retry_after"] != 5.0 {
		t.Fatalf("%d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	if !strings.Contains(e.ToolResultText(), e.Request.URL) {
		t.Fatal(e.ToolResultText())
	}

	none := &RequiredError{Reason: ReasonUnavailable}
	if !errors.Is(none, ErrUnavailable) || none.RequestID() != "" || none.RetryAfter != 0 {
		t.Fatal(none)
	}
	rec = httptest.NewRecorder()
	none.WriteResponse(rec)
	if rec.Code != 403 || rec.Header().Get("Retry-After") != "" || strings.Contains(rec.Body.String(), "approval_url") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}

	for _, r := range []string{ReasonRequired, ReasonDenied, ReasonExpired, ReasonQueueFull, ReasonRateLimited, ReasonLimitReached} {
		if !IsReason(r) {
			t.Fatal(r)
		}
	}
	if IsReason("") || IsReason("forbidden") {
		t.Fatal("IsReason")
	}

	// A limit says when to try again, when the answer did.
	limited := &RequiredError{Reason: ReasonRateLimited, Tool: "write_file", RetryAfter: 30 * time.Second}
	if text := limited.ToolResultText(); !strings.HasSuffix(text, " Try again in 30 seconds.") || !strings.Contains(text, "write_file") {
		t.Fatal(text)
	}
	if text := (&RequiredError{Reason: ReasonQueueFull}).ToolResultText(); strings.Contains(text, "Try again in") {
		t.Fatal(text)
	}
}
