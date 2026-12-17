package pontive_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
)

func TestResponseWrite(t *testing.T) {
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "text/plain")
	rec.Header().Set("Access-Control-Allow-Origin", "*")
	r := &pontive.Response{
		Status: http.StatusForbidden,
		Header: http.Header{"Content-Type": {"application/json"}, "retry-after": {"5"}, "Vary": {"A", "B"}},
		Body:   []byte(`{"error":"x"}` + "\n"),
	}
	r.Write(rec)
	h := rec.Result().Header
	if rec.Code != 403 || rec.Body.String() != `{"error":"x"}`+"\n" {
		t.Fatalf("%d %q", rec.Code, rec.Body)
	}
	if got := h.Values("Content-Type"); len(got) != 1 || got[0] != "application/json" {
		t.Fatalf("a header the response sets replaces the writer's: %v", got)
	}
	if h.Get("Access-Control-Allow-Origin") != "*" || h.Get("Retry-After") != "5" || len(h.Values("Vary")) != 2 {
		t.Fatalf("headers: %v", h)
	}

	rec = httptest.NewRecorder()
	(&pontive.Response{}).Write(rec)
	if rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatalf("zero response: %d %q", rec.Code, rec.Body)
	}
}
