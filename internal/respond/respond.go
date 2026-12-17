// Package respond builds the SDK's JSON answers as [pontive.Response] values,
// so every package writes them the same way.
package respond

import (
	"encoding/json"
	"net/http"

	pontive "github.com/pontivehq/pontive-go"
)

// JSON is an answer with a JSON body: Content-Type application/json,
// Cache-Control no-store, and body as encoding/json's Encoder writes it,
// HTML escaped and with a closing newline.
func JSON(status int, body any) *pontive.Response {
	b, err := json.Marshal(body)
	if err == nil {
		b = append(b, '\n')
	}
	return &pontive.Response{
		Status: status,
		Header: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}},
		Body:   b,
	}
}
