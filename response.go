package pontive

import "net/http"

// Response is an answer to a caller as data: the status, headers and body the
// SDK's middleware writes for a refusal. The middleware writes it with
// [Response.Write]; a service with no [http.ResponseWriter], such as an
// Envoy external authorization server, sends the same three values its own
// way, so it answers in the SDK's words byte for byte.
//
// The resourceserver, approval and transactions packages build them:
// resourceserver.ErrorResponse and transactions.ErrorResponse for any error
// their calls return, a refusal's own Response method, and
// resourceserver.ToolErrorResponse for an MCP tool error.
type Response struct {
	// Status is the HTTP status: 401, 403, 402, 429, 503 and the like, or 200
	// for an MCP tool error.
	Status int
	// Header are the headers the answer sets, such as Content-Type,
	// Cache-Control, WWW-Authenticate and Retry-After, by canonical name.
	Header http.Header
	// Body is the body exactly as written.
	Body []byte
}

// Write answers with the response: each of its headers replaces any value w
// already holds under that name, then the status, then the body. A zero
// Status writes 200.
func (r *Response) Write(w http.ResponseWriter) {
	h := w.Header()
	for name, values := range r.Header {
		h.Del(name)
		for _, v := range values {
			h.Add(name, v)
		}
	}
	status := r.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if len(r.Body) > 0 {
		_, _ = w.Write(r.Body)
	}
}
