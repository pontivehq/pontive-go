package pontive

// The environment contract (pontive-spec 47 §6.1): the variables the SDK falls
// back to when an app does not set a field. A value set in code always wins,
// and a blank variable counts as unset.
//
// serverauth.New reads the first four. The rest are listed so every Pontive
// SDK names them the same way; phase 1 of this SDK does not read them.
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
)
