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
// in package management, and so do optional fields: a pointer set with [Ptr],
// and a [Nullable] only where null clears something, such as a secret key's
// description on an update: left out by its zero value, null with [Null], a
// value with [Value].
//
// A b2c project is upgraded to b2b once, never back: PreviewUpgrade states the
// new charges and returns a token, and Upgrade takes it back. Its refusals
// match ErrPreviewStale, preview again; ErrOrganizationLimitExceeded, change
// plan first; and ErrTenancyModeB2B, already b2b.
//
//	preview, err := client.Projects.PreviewUpgrade(ctx, "proj_…")
//	project, err := client.Projects.Upgrade(ctx, "proj_…", &platform.UpgradeProjectRequest{Token: platform.Ptr(preview.Token)})
//	if errors.Is(err, platform.ErrPreviewStale) {
//		…
//	}
package platform
