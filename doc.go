// Package pontive is the Pontive SDK for Go.
//
// The SDK is a package per job, with this package holding what they share.
// Among them:
//
//   - [github.com/pontivehq/pontive-go/resourceserver] protects an API or an MCP
//     server: it verifies the access tokens your Pontive instance issued for it,
//     hands your handlers a [resourceserver.Principal], answers a missing or
//     failing token with the challenge OAuth and MCP clients follow, and serves
//     the API's protected resource metadata (RFC 9728). Its mcpsdk package
//     connects it to the official MCP Go SDK, sending the approval page of a
//     gated tool, and the page a tool's provider token needs the user to act
//     on, by URL-mode elicitation.
//   - [github.com/pontivehq/pontive-go/serverauth] signs users in to a web app
//     on its server: sign-in, callback, sign-out and organization switching
//     routes, an encrypted session cookie, and a refresh that never spends a
//     refresh token twice.
//   - [github.com/pontivehq/pontive-go/authz] asks Pontive whether a verified
//     principal may act on a resource, delegated agents included.
//   - [github.com/pontivehq/pontive-go/approval] is agent approvals: the
//     "approval required" answer a check gives for a call a person must
//     approve, the details digest that ties an approval to one call, and CIBA
//     for an agent that asks in advance.
//   - [github.com/pontivehq/pontive-go/providertoken] gets a user's provider
//     token (Google, Slack, …) from their connected account, for an agent
//     acting for them or a registered API's backend, by token exchange at the
//     auth domain, with the link to send the user to when they must connect
//     the account or have the release approved.
//   - [github.com/pontivehq/pontive-go/billing] bills a verified caller's usage
//     to its organization's Customer and says who used: the user, the agent
//     acting for them or the third-party client they came through. It
//     batches usage events, and checks and consumes entitlements.
//   - [github.com/pontivehq/pontive-go/management] is the management API
//     client: users, organizations, apps, roles, billing and the rest, one
//     method per operation, generated from the API's OpenAPI documents.
//
// [Response] is an answer as data, its status, headers and body: every
// refusal the middleware writes is one, for a service that has no
// http.ResponseWriter to write it to, such as an Envoy external
// authorization server.
//
// It is the Go counterpart of the @pontive/server package: the same
// options, the same PONTIVE_* environment variables, the same error codes and
// the same session cookie format, so a Go app and a Node app sharing a domain
// and a session secret read each other's sessions.
//
// [resourceserver.Principal]: https://pkg.go.dev/github.com/pontivehq/pontive-go/resourceserver#Principal
package pontive
