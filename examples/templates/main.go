// Command templates imports a catalog template billing renders, such as
// ai_credits_starter, into the instance's catalog by reference: billing
// renders the template with the parameters given and imports what it
// rendered, so the document never passes through this command. It lists the
// templates and their parameters, plans the import, and with -apply applies
// the version the plan rendered. A first import is create_only, which adds
// new objects only and never changes what the catalog has. -update applies a
// newer version over an earlier import, with the parameters of the newest
// import under the same key prefix, so the markup and prices given then stay.
//
//	PONTIVE_SECRET_KEY=… go run ./templates -list
//	PONTIVE_SECRET_KEY=… go run ./templates -p currency=EUR -p key_prefix=ai
//	PONTIVE_SECRET_KEY=… go run ./templates -p currency=EUR -p key_prefix=ai -apply
//	PONTIVE_SECRET_KEY=… go run ./templates -p key_prefix=ai -update -apply
//
// The key needs sys:billing:read to list and read the imports, and
// sys:billing:manage to import. main_test.go runs it against a fake
// management API.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"github.com/pontivehq/pontive-go/management"
)

// params is the repeated -p key=value flag. A value is sent as a string,
// which billing reads for every parameter type but a boolean and a list:
// those are given as JSON, such as -p providers=["anthropic"].
type params map[string]string

func (p params) String() string { return fmt.Sprint(map[string]string(p)) }

func (p params) Set(kv string) error {
	k, v, ok := strings.Cut(kv, "=")
	if !ok || k == "" {
		return fmt.Errorf("want key=value, got %q", kv)
	}
	p[k] = v
	return nil
}

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, management.Config{}); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, args []string, out io.Writer, cfg management.Config) error {
	fs := flag.NewFlagSet("templates", flag.ContinueOnError)
	list := fs.Bool("list", false, "list the templates and their parameters, and stop")
	template := fs.String("template", management.TemplateAICreditsStarter, "the template's key")
	version := fs.String("version", "", "the template's version, YYYY-MM; the latest when empty")
	apply := fs.Bool("apply", false, "apply the plan; without it the import is a dry run")
	update := fs.Bool("update", false, "update an earlier import of the key prefix to the version, mode apply, with its parameters")
	given := params{}
	fs.Var(given, "p", "a parameter, key=value; repeat it")
	if err := fs.Parse(args); err != nil {
		return err
	}

	client, err := management.New(cfg) // PONTIVE_SECRET_KEY when cfg has no Credential
	if err != nil {
		return err
	}
	billing := client.Billing.Catalog

	if *list {
		for t, err := range billing.Templates.All(ctx, nil) {
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "%s %s: %s\n", t.Key, t.Version, t.Name)
			for _, p := range t.Parameters {
				fmt.Fprintf(out, "  %s %s, default %v: %s\n", p.Key, p.Type, p.DefaultValue, p.Description)
			}
		}
		return nil
	}

	values := parameters(given)
	mode := management.ImportModeCreateOnly
	if *update {
		// The newest import under this key prefix holds the parameters to
		// keep: defaults in their place would reprice every model.
		previous, err := newestImport(ctx, billing.Templates, *template, given["key_prefix"])
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "updating the %s import of %s %s\n", previous.Mode, previous.Key, previous.Version)
		for k, v := range previous.Parameters {
			if _, ok := values[k]; !ok {
				values[k] = v
			}
		}
		mode = management.ImportModeApply
	}

	req := management.TemplateImportRequest(*template, values)
	req.Mode = management.Ptr(mode)
	if *version != "" {
		req.Template.Version = management.Ptr(*version)
	}
	// A dry run first, of the latest version unless one was named.
	plan, err := importPlan(ctx, billing, req, out)
	if err != nil || !*apply || len(plan.Conflicts) > 0 {
		return err
	}
	// The apply names the version the dry run rendered, so a billing
	// release in between never changes what applies.
	req.Template.Version = management.Ptr(plan.Template.Version)
	req.DryRun = management.Ptr(false)
	_, err = importPlan(ctx, billing, req, out)
	return err
}

// importPlan sends the import and prints its plan.
func importPlan(ctx context.Context, billing *management.BillingCatalogService, req *management.ImportCatalogRequest, out io.Writer) (*management.CatalogImportPlan, error) {
	plan, err := billing.Import(ctx, req)
	var apiErr *management.APIError
	switch {
	case errors.Is(err, management.ErrTemplateNotFound):
		return nil, fmt.Errorf("no template %s %s: run with -list", *req.Template.Key, deref(req.Template.Version))
	case (errors.Is(err, management.ErrTemplateParametersInvalid) || errors.Is(err, management.ErrConflict)) && errors.As(err, &apiErr):
		for _, d := range apiErr.Details {
			fmt.Fprintf(out, "%s: %s\n", d.Field, d.Message)
		}
		return nil, err
	case err != nil:
		return nil, err
	}
	for _, c := range plan.Created {
		fmt.Fprintf(out, "create %s %s\n", c.Kind, c.Key)
	}
	for _, c := range plan.Changed {
		fmt.Fprintf(out, "change %s %s\n", c.Kind, c.Key)
	}
	for _, c := range plan.Conflicts {
		fmt.Fprintf(out, "conflict %s %s.%s: %s\n", c.Kind, c.Key, c.Field, c.Message)
	}
	rendered := ""
	if plan.Template != nil {
		rendered = " " + plan.Template.Version
	}
	switch {
	case len(plan.Conflicts) > 0:
		fmt.Fprintln(out, "the catalog has some of these objects already: nothing was imported")
	case plan.DryRun:
		fmt.Fprintf(out, "a dry run of%s: run again with -apply to import\n", rendered)
	default:
		fmt.Fprintf(out, "imported%s: %d created, %d changed\n", rendered, len(plan.Created), len(plan.Changed))
	}
	return plan, nil
}

// newestImport is billing's newest record of an import of template under
// keyPrefix, "" for none: the records are newest first.
func newestImport(ctx context.Context, templates *management.BillingCatalogTemplatesService, template, keyPrefix string) (*management.CatalogTemplateImport, error) {
	for rec, err := range templates.AllImports(ctx, template, nil) {
		if err != nil {
			return nil, err
		}
		if deref(rec.KeyPrefix) == keyPrefix {
			return &rec, nil
		}
	}
	return nil, fmt.Errorf("no import of %s with key prefix %q to update: import it first", template, keyPrefix)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// parameters are the -p values: a list given as JSON, such as
// ["anthropic"], or a boolean, as itself; any other value as a string.
func parameters(given params) map[string]any {
	out := make(map[string]any, len(given))
	for k, v := range given {
		var list []string
		switch {
		case v == "true" || v == "false":
			out[k] = v == "true"
		case strings.HasPrefix(v, "[") && json.Unmarshal([]byte(v), &list) == nil:
			out[k] = list
		default:
			out[k] = v
		}
	}
	return out
}
