# Security

This SDK verifies access tokens and holds sign-in sessions for the apps that import it. A way to get a token or a session accepted that should be refused, to read or alter a sealed session cookie, or to redirect a signed-in user off the app is a security issue, not a bug report.

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** on this repository. Please do not open a public issue.

Include the version, what an attacker sends or controls, and what the app then accepts or does. We aim to acknowledge reports within three working days.

## What protects this repository

- `main` is protected: every change goes through a reviewed pull request, CI must pass, and history cannot be rewritten.
- CI runs `go vet`, `golangci-lint` (with `gosec`), the tests with the race detector, and `govulncheck` on the two latest Go releases.
- The module has one dependency, `github.com/go-jose/go-jose/v4`, kept current by Dependabot.

For Pontive's services themselves (sign-in, the APIs, the MCP server), use the same reporting channel.
