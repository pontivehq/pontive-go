package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// maxCountAnswer bounds the count endpoint's answer read.
const maxCountAnswer = 1 << 20

// headers the count request does not copy from the call's.
var uncopied = map[string]bool{
	"Content-Length": true, "Content-Type": true, "Accept": true, "Idempotency-Key": true, "X-Stainless-Retry-Count": true,
}

// count asks the provider's free count endpoint for the call's input
// tokens (pontive-spec 57 §7.4): Anthropic's POST …/messages/count_tokens
// or OpenAI's POST …/responses/input_tokens, beside the call's path, with
// its query and headers. ok is false when the endpoint answered 404 or 405
// before, or the count failed; the estimate then stands.
func (t *transport) count(ctx context.Context, call *http.Request, r *request) (int64, bool) {
	key := countKey(call.URL, r.kind)
	if t.noCount(key) {
		return 0, false
	}
	u := *call.URL
	u.Path = strings.TrimRight(call.URL.Path, "/") + "/" + countSegments[r.kind]
	u.RawPath = ""
	// The call's own scheme and host, which its SDK chose.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(r.countBody())) //nolint:gosec // not user input
	if err != nil {
		return 0, false
	}
	for k, v := range call.Header {
		if !uncopied[http.CanonicalHeaderKey(k)] {
			req.Header[k] = v
		}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := t.base.RoundTrip(req)
	if err != nil {
		return 0, false
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxCountAnswer))
		_ = res.Body.Close()
	}()
	switch {
	case res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusMethodNotAllowed:
		// A gateway without the endpoint: remembered for the process.
		t.uncounted.Store(key, struct{}{})
		return 0, false
	case res.StatusCode < 200 || res.StatusCode > 299:
		return 0, false
	}
	var answer struct {
		InputTokens *int64 `json:"input_tokens"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, maxCountAnswer)).Decode(&answer) != nil || answer.InputTokens == nil || *answer.InputTokens < 0 {
		return 0, false
	}
	return max(1, *answer.InputTokens), true
}

// countKey is a count endpoint's URL without its query: the one a 404 or a
// 405 is remembered by.
func countKey(call *url.URL, k kind) string {
	return call.Scheme + "://" + call.Host + strings.TrimRight(call.Path, "/") + "/" + countSegments[k]
}

// noCount reports whether the count endpoint answered 404 or 405 before.
func (t *transport) noCount(key string) bool {
	_, gone := t.uncounted.Load(key)
	return gone
}
