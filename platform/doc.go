// Package platform is the Pontive platform API client (pontive-spec 48):
// api.pontive.com, with a workspace secret key (pontive_wsk_…) or a personal
// access token (pontive_pat_…).
//
//	client, err := platform.New(platform.Config{}) // PONTIVE_WORKSPACE_KEY or PONTIVE_ACCESS_TOKEN
//	project, err := client.Projects.Get(ctx, "proj_…")
//	for instance, err := range client.Instances.All(ctx, &platform.ListInstancesParams{ProjectID: "proj_…"}) {
//		…
//	}
//
// A workspace secret key or personal access token reaches one workspace, with
// its role there. Retries, idempotency keys, typed errors and paging work as
// in package management.
package platform
