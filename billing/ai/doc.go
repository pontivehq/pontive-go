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
//     divided by 3, plus 1,600 tokens per image, audio, file or document
//     part;
//  2. holds the worst case for the Customer, attributed as the token
//     attributes it, a line for each feature the binding meters, all on the
//     usage event type llm_call: the input at the estimate, marked
//     estimated, the cached and cache-write input at a token each, so the
//     settle may name them, and the output at its maximum. This hold is the
//     only call the transport waits for before the provider is called;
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
// The SDKs retry a failed attempt. The transport knows a retry by the
// request's method, URL and body: it keeps the call's transaction id once
// the failed attempt's release has landed, and takes {id}-r{n} while it is
// still on its way, so a retry never meets the hold being released. A
// refusal is answered again on the SDK's retries, told by their
// X-Stainless-Retry-Count header, without asking billing. The SDKs retry
// any error a transport returns and keep it as the cause of theirs, so
// errors.As finds a *RefusedError through it; it reaches the caller after
// their retry waits, about a second and a half at their default of two
// retries.
package ai
