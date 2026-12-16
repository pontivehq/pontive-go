// Package ai meters LLM calls made with the OpenAI and Anthropic Go SDKs,
// or any client that speaks their APIs, for the principal a request is
// made for (pontive-spec 57 §7.3 to §7.5).
//
// [Transport] is an http.RoundTripper for the provider SDK's HTTP client.
// [Bind] puts the principal's entitlements on the context the call is made
// with. For each attempt the SDK makes, the transport:
//
//  1. reads the request: the model, the most output it may make, whether
//     it streams, and its input, estimated at the UTF-8 bytes of its text
//     divided by 3, plus an allowance per image, audio or file part;
//  2. holds the worst case for the Customer, attributed as the token
//     attributes it: input at the estimate, marked estimated, output at its
//     maximum. This hold is the only call the transport waits for before
//     the provider is called;
//  3. when the hold is refused for an amount, or allowed near a limit, asks
//     the provider's free count endpoint for the exact input and holds
//     again: Anthropic's POST /v1/messages/count_tokens, OpenAI's POST
//     /v1/responses/input_tokens;
//  4. calls the provider, or answers a *[RefusedError] without calling it;
//  5. settles the tokens the response reports, streamed or not, once its
//     body ends or is closed, off the response path; or, when the provider
//     answers an error, releases the hold for the SDK's retry.
//
// Settles and releases are sent by the [billing.Client] in the background,
// and a failure reaches its Config.OnError as a *[billing.HoldError]; Close
// the billing client on shutdown to send what is pending.
//
// Usage:
//
//	hc := &http.Client{Transport: ai.Transport(nil)}
//	client := openai.NewClient(option.WithHTTPClient(hc))
//
//	ctx := ai.Bind(r.Context(), bc.Entitlements.FromToken(principal), ai.Preset(ai.PresetStarter))
//	resp, err := client.Chat.Completions.New(ctx, params)
//	var refused *ai.RefusedError
//	if errors.As(err, &refused) {
//		// Out of credits, or over a member's or an agent's limit.
//	}
//
// When billing does not answer a hold, each line's feature's on_unavailable
// decides, as the billing client last saw it for the Customer
// (pontive-spec 56 §5.8): the call goes ahead when all are allow, and its
// usage is written once billing answers; otherwise the call fails with an
// error matching [billing.ErrUnavailable].
//
// A call made for a Customer rather than a token binds
// b.Entitlements.FromToken(nil, billing.TokenOptions{CustomerID: "cus_…"}),
// unattributed.
//
// The SDKs retry a failed attempt. The transport tells a retry from a new
// call by the SDK's X-Stainless-Retry-Count header and the request's
// method, URL and body: a retry is held under the same transaction id, and
// a refusal is answered again without asking billing. The SDKs retry any
// error a transport returns, so a refusal reaches the caller after their
// retry waits, about a second and a half at their default of two retries.
package ai
