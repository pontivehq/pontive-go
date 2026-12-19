package resourcefilter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/pontivehq/pontive-go/management"
)

// GetOptions are [Get]'s options. The zero value asks afresh.
type GetOptions struct {
	// Previous is the filter this one replaces, kept up to its answer's
	// max-age. Its ETag is sent as If-None-Match, and an unchanged answer,
	// 304, returns Previous itself. nil asks afresh.
	Previous *ResourceFilter
	// RequestOptions change the call, such as management.WithTimeout. An
	// management.OnResponse among them is called as on any call.
	RequestOptions []management.RequestOption
}

// Get asks which rows of req.Resource.Type the subject may do
// req.Action.Name on (POST /v1/resource-filters on the authz host,
// pontive-spec 60), as a [ResourceFilter] to apply to the caller's own copy
// of its organizations and resources: [ResourceFilter.SQL] for Postgres,
// MySQL or SQLite, [ResourceFilter.Explain] for a row. The call is the
// management client's, with its retries, hosts and typed errors: a refusal
// is a *management.APIError. The answer is read as [Parse] reads it, from
// the body as it came, so anything this package does not know is an
// [*Error]: an unknown kind or field, an entry named both ways or neither,
// a field of the wrong shape. A later addition to the answer is refused,
// never read as a wider grant: update the SDK.
//
// A filter decides what a list, a search or a retrieval shows. Opening,
// changing, deleting, sharing or exporting a row, and any tool an agent
// calls on one, takes a live check, as the row may have changed since the
// filter was made.
func Get(ctx context.Context, client *management.Client, req *management.ResourceFilterRequest, opts GetOptions) (*ResourceFilter, error) {
	if client == nil {
		return nil, errors.New("pontive: resource filter: no management client")
	}
	var params *management.CreateResourceFilterParams
	if opts.Previous != nil && opts.Previous.etag != "" {
		params = &management.CreateResourceFilterParams{IfNoneMatch: opts.Previous.etag}
	}
	// The last response's body and ETag, read before the client decodes the
	// body into its own type, which keeps no field it does not declare.
	var body []byte
	var etag string
	reqOpts := append(slices.Clone(opts.RequestOptions), management.OnResponse(func(r *http.Response) {
		body, etag = nil, r.Header.Get("ETag")
		if r.StatusCode >= 200 && r.StatusCode < 300 {
			body, _ = io.ReadAll(r.Body)
		}
	}))

	_, err := client.Authz.CreateResourceFilter(ctx, req, params, reqOpts...)
	if err != nil {
		var apiErr *management.APIError
		if errors.As(err, &apiErr) {
			if apiErr.StatusCode == http.StatusNotModified && opts.Previous != nil {
				return opts.Previous, nil
			}
			return nil, err
		}
		var syntaxErr *json.SyntaxError
		var typeErr *json.UnmarshalTypeError
		if !errors.As(err, &syntaxErr) && !errors.As(err, &typeErr) {
			return nil, err
		}
		// The client's type refused the body: say what is wrong with it.
		if _, perr := Parse(body); perr != nil {
			return nil, perr
		}
		return nil, invalidAnswer("answer", "the answer does not decode: "+err.Error())
	}
	f, err := Parse(body)
	if err != nil {
		return nil, err
	}
	f.etag = etag
	return f, nil
}
