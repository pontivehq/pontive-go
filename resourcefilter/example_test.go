package resourcefilter_test

import (
	"context"
	"fmt"
	"log"

	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourcefilter"
)

// Ask which docs a user may read, as SQL for your own docs table.
func ExampleGet() {
	client, err := management.New(management.Config{}) // PONTIVE_SECRET_KEY
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	req := &management.ResourceFilterRequest{
		Subject:  &management.AuthZENSubject{Type: management.Ptr("user"), ID: management.Ptr("user_alice")},
		Action:   &management.AuthZENAction{Name: management.Ptr("doc:read")},
		Resource: &management.AuthZENResource{Type: management.Ptr("doc")},
	}
	filter, err := resourcefilter.Get(ctx, client, req, resourcefilter.GetOptions{})
	if err != nil {
		log.Fatal(err)
	}
	// Within its max-age, ask again with the filter kept: a 304 returns it.
	filter, err = resourcefilter.Get(ctx, client, req, resourcefilter.GetOptions{Previous: filter})
	if err != nil {
		log.Fatal(err)
	}
	q, err := filter.SQL(resourcefilter.SQLOptions{
		Dialect: resourcefilter.Postgres,
		Columns: resourcefilter.Columns{ID: "d.id", Organization: "d.org_id", Ancestors: "d.ancestor_ids"},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("SELECT d.* FROM docs d WHERE "+q.Where, q.Params)
}

// Render an answer for Postgres, with an action column, and say why a row
// is shown.
func ExampleResourceFilter_SQL() {
	filter, err := resourcefilter.Parse([]byte(`{
		"kind": "conditional",
		"conditions": {
			"subtrees": [{"type": "folder", "external_id": "fin", "include_self": false, "roles": ["editor"]}],
			"resources": [{"type": "doc", "external_id": "doc-4", "roles": ["viewer"]}]
		},
		"more_actions": {"doc:update": {"kind": "conditional", "conditions": {"subtrees": [{"type": "folder", "external_id": "fin", "include_self": false, "roles": ["editor"]}]}}}
	}`))
	if err != nil {
		log.Fatal(err)
	}
	q, err := filter.SQL(resourcefilter.SQLOptions{
		Dialect: resourcefilter.Postgres,
		Columns: resourcefilter.Columns{ID: "d.id", Organization: "d.org_id", Ancestors: "d.ancestor_ids"},
		Actions: []resourcefilter.ActionColumn{{Action: "doc:update", Alias: "can_update"}},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("SELECT d.*, " + q.Select + " FROM docs d WHERE " + q.Where)
	fmt.Println(q.Params)

	org := "acct-7"
	why, err := filter.Explain(resourcefilter.ExplainRow{ID: "doc-1", Organization: &org, Ancestors: []string{"org:acct-7", "folder:fin"}})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(why.Matched, why.Entry.ExternalID, why.Entry.Roles)
	// Output:
	// SELECT d.*, (d.ancestor_ids && $1) IS TRUE AS can_update FROM docs d WHERE (d.ancestor_ids && $2 OR d.id = ANY($3))
	// [[folder:fin] [folder:fin] [doc-4]]
	// subtree fin [editor]
}

// Render for a query builder that numbers ? itself and adds the select and
// the where apart, as squirrel does on Postgres: each fragment with its own
// values, each list one TextArray.
func ExampleResourceFilter_SQL_question() {
	filter, err := resourcefilter.Parse([]byte(`{
		"kind": "conditional",
		"conditions": {"subtrees": [{"type": "folder", "external_id": "fin", "include_self": false}]},
		"more_actions": {"doc:update": {"kind": "conditional", "conditions": {"organizations": [{"type": "org", "external_id": "acct-7"}]}}}
	}`))
	if err != nil {
		log.Fatal(err)
	}
	q, err := filter.SQL(resourcefilter.SQLOptions{
		Dialect:      resourcefilter.Postgres,
		Placeholders: resourcefilter.Question,
		Columns:      resourcefilter.Columns{ID: "d.id", Organization: "d.org_id", Ancestors: "d.ancestor_ids"},
		Actions:      []resourcefilter.ActionColumn{{Action: "doc:update", Alias: "can_update"}},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(q.Select, q.SelectParams)
	fmt.Println(q.Where, q.WhereParams)
	value, err := q.WhereParams[0].(resourcefilter.TextArray).Value()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(value)
	// Output:
	// (d.org_id = ANY(?)) IS TRUE AS can_update [[acct-7]]
	// (d.ancestor_ids && ?) [[folder:fin]]
	// {"folder:fin"}
}
