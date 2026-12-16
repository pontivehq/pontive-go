package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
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
// or OpenAI's POST …/responses/input_tokens, under the call's base URL and
// with its headers. ok is false when the call cannot be counted, the base
// URL answered 404 before, or the count failed; the estimate then stands.
func (t *transport) count(ctx context.Context, call *http.Request, r *request) (int64, bool) {
	if !r.countable {
		return 0, false
	}
	paths := countPaths[r.kind]
	path := strings.TrimSuffix(call.URL.Path, "/")
	base := call.URL.Scheme + "://" + call.URL.Host + strings.TrimSuffix(path, paths[0])
	if _, gone := t.noCount.Load(base); gone {
		return 0, false
	}
	u := *call.URL
	u.Path = strings.TrimSuffix(path, paths[0]) + paths[1]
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
	case res.StatusCode == http.StatusNotFound:
		// A gateway without the endpoint: remembered for the process.
		t.noCount.Store(base, struct{}{})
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
