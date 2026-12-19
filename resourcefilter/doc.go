// Package resourcefilter filters your own tables by access (pontive-spec
// 60). When you keep your own copy of your organizations and resources,
// such as a docs table or a vector store's chunks, [Get] asks Pontive which
// of them a user, an agent or a service account may see, once, and gives it
// as SQL for your own query (POST /v1/resource-filters on the authz host):
//
//	client, err := management.New(management.Config{}) // PONTIVE_SECRET_KEY
//	if err != nil {
//		log.Fatal(err)
//	}
//
//	filter, err := resourcefilter.Get(ctx, client, &management.ResourceFilterRequest{
//		Subject:  &management.AuthZENSubject{Type: management.Ptr("user"), ID: management.Ptr(userID)},
//		Action:   &management.AuthZENAction{Name: management.Ptr("doc:read")},
//		Resource: &management.AuthZENResource{Type: management.Ptr("doc")},
//		Context: &management.ResourceFilterContext{
//			IdentifyBy: &management.ResourceFilterIdentifyBy{ // name rows by your own ids
//				Organizations: management.Ptr("external_id"),
//				Resources:     management.Ptr("external_id"),
//			},
//			MoreActions: []string{"doc:update"}, // up to 5, each a column in Select
//		},
//	}, resourcefilter.GetOptions{})
//	if err != nil {
//		return err
//	}
//
//	q, err := filter.SQL(resourcefilter.SQLOptions{
//		Dialect: resourcefilter.Postgres, // or MySQL, SQLite
//		Columns: resourcefilter.Columns{ID: "d.id", Organization: "d.org_id", Ancestors: "d.ancestor_ids"},
//		Actions: []resourcefilter.ActionColumn{{Action: "doc:update", Alias: "can_update"}},
//	})
//	if err != nil {
//		return err
//	}
//	rows, err := db.Query(ctx, "SELECT d.*, "+q.Select+" FROM docs d WHERE "+q.Where, q.Params...)
//
// Every value is a parameter, Params in the order of Select then Where; a
// Postgres query with its own parameters first starts ours at ParamStart.
// In Postgres each list is one [TextArray] parameter, which pgx, lib/pq and
// GORM bind as one text[]. A query builder that numbers ? itself and adds
// the select and the where apart (GORM, squirrel, Bun, goqu) takes
// Placeholders: [Question] and binds SelectParams with Select and
// WhereParams with Where; for GORM, the gormfilter package does it. Each
// action column is true or false, never NULL. The answer is all, none, or
// conditions on organizations, subtrees and resources, and the helper
// renders each:
//
//   - The columns it needs. ID, the row's Pontive id or external_id;
//     Organization, its organization's; Ancestors, the ids of the resources
//     above it, root side first (a text[] in Postgres, a JSON array in MySQL
//     and SQLite). Where your copy names resources by external id, an
//     ancestor is type:external_id, such as folder:12, because an external
//     id is unique only within its type: a folder 12 and a project 12 are
//     different ancestors. Pontive ids are unique, so they stay bare. A copy
//     that keeps only a parent column gives Parent and a [Hierarchy] (Table,
//     ID, Parent, Type) instead, and the helper walks it with a recursive
//     query. A condition whose column you did not give is refused: the
//     helper never admits more than the answer does. Ids are compared as
//     stored: in MySQL, give the id, organization and parent columns a
//     binary collation (utf8mb4_bin or utf8mb4_0900_bin), as MySQL's
//     default ignores case and accents and would admit ACCT-7's rows for
//     acct-7.
//   - Suspended organizations are excluded for you. When the answer is
//     everything, it names the suspended organizations and the SQL leaves
//     them out. If you keep each organization's status yourself, ask with
//     context.exclude_suspended false and exclude them in your own query.
//   - Why a row is shown. filter.Explain(resourcefilter.ExplainRow{ID,
//     Organization, Ancestors}) names the entry that admits it, with its
//     roles, or nil; with an action, that action's filter. Why a row is not
//     shown is POST /v1/authz/explain.
//   - Keeping it. An answer may be kept for its max-age (10 s). Pass it back
//     as GetOptions.Previous and Pontive answers 304 when nothing changed,
//     which gives you the same filter. [FromResponse] reads an answer the
//     management client fetched some other way, and [Parse] a body you
//     hold.
//
// A filter decides what a list, a search or a retrieval shows. Opening,
// changing, deleting, sharing or exporting a row, and any tool an agent
// calls on one, takes a live check (the authz package's Check), as a row
// may have changed since the filter was made.
//
// # Refusals
//
// Every helper fails closed: a kind or a field it does not know, or a
// condition it cannot render, is an [*Error] with its Code instead of being
// left out, so a later addition to the answer is never read as a wider
// grant. The answers, options, rows and SQL of
// testdata/resource-filter-vectors.json, the corpus every Pontive server SDK
// shares, are rendered here byte for byte.
package resourcefilter
