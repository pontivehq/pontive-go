package management

import (
	"net/http"
	"time"
)

// A RequestOption changes one call.
type RequestOption func(*requestOptions)

type requestOptions struct {
	idempotencyKey string
	header         map[string]string
	maxRetries     int
	timeout        time.Duration
	onResponse     []func(*http.Response)
}

// WithIdempotencyKey sets the call's X-Idempotency-Key. Operations that take
// one get a random key by default, the same across the call's retries; set
// your own to make a call safe to repeat across processes.
func WithIdempotencyKey(key string) RequestOption {
	return func(o *requestOptions) { o.idempotencyKey = key }
}

// WithHeader adds a header to the call.
func WithHeader(name, value string) RequestOption {
	return func(o *requestOptions) {
		if o.header == nil {
			o.header = map[string]string{}
		}
		o.header[name] = value
	}
}

// WithMaxRetries sets how many times the call is retried; 0 turns retries off.
func WithMaxRetries(n int) RequestOption {
	return func(o *requestOptions) { o.maxRetries = max(n, 0) }
}

// WithTimeout bounds the call, its retries included.
func WithTimeout(d time.Duration) RequestOption {
	return func(o *requestOptions) { o.timeout = d }
}

// OnResponse is called with every HTTP response the call gets, its retries
// included, before the body is decoded. The body is the one the call read:
// read it for the bytes the API sent, such as a field the call's type does
// not declare. Use it to read a header, such as the ETag an If-Match update
// needs:
//
//	var etag string
//	policy, err := client.Authn.PasswordPolicy.Get(ctx, management.OnResponse(func(r *http.Response) {
//		etag = r.Header.Get("ETag")
//	}))
//
// Every OnResponse given to a call is called, in the order given, each with
// the body from its start.
func OnResponse(f func(*http.Response)) RequestOption {
	return func(o *requestOptions) {
		if f != nil {
			o.onResponse = append(o.onResponse, f) //nolint:bodyclose // the client closes the body; f reads a copy of it
		}
	}
}
