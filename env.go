package pontive

// The environment contract (pontive-spec 47 §6.1): the variables the SDK falls
// back to when an app does not set a field. A value set in code always wins,
// and a blank variable counts as unset.
//
// serverauth.New reads the first four and PONTIVE_PROXY_HOPS; management.New
// reads PONTIVE_SECRET_KEY, PONTIVE_ISSUER and PONTIVE_INSTANCE_ID, and also
// PONTIVE_MANAGEMENT_URL and PONTIVE_REGION; resourceserver.New reads
// PONTIVE_SECRET_KEY for approval checks when Config.Approvals sets no
// credential.
const (
	// EnvIssuer holds the instance's issuer, its auth domain origin.
	EnvIssuer = "PONTIVE_ISSUER"
	// EnvClientID holds the app's id (app_…).
	EnvClientID = "PONTIVE_CLIENT_ID"
	// EnvClientSecret holds a confidential (web) app's client secret.
	EnvClientSecret = "PONTIVE_CLIENT_SECRET"
	// EnvSessionSecret holds 32 or more random characters that encrypt the
	// session cookie.
	EnvSessionSecret = "PONTIVE_SESSION_SECRET"
	// EnvSecretKey holds the instance's secret key, for management calls.
	EnvSecretKey = "PONTIVE_SECRET_KEY"
	// EnvInstanceID holds the instance's id. Not secret.
	EnvInstanceID = "PONTIVE_INSTANCE_ID"
	// EnvProxyHops holds how many proxies stand in front of the app's server,
	// each appending to X-Forwarded-For (serverauth.Config.ProxyHops).
	EnvProxyHops = "PONTIVE_PROXY_HOPS"
)
