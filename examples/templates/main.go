// Command templates imports a catalog template billing renders, such as
// ai_credits_starter, into the instance's catalog: it lists the templates
// and their parameters, renders one with the parameters given, plans its
// import with mode create_only, which adds new objects only and never
// changes what the catalog has, and applies the plan with -apply.
//
//	PONTIVE_SECRET_KEY=… go run ./templates -list
//	PONTIVE_SECRET_KEY=… go run ./templates -p currency=EUR -p key_prefix=ai
//	PONTIVE_SECRET_KEY=… go run ./templates -p currency=EUR -p key_prefix=ai -apply
//
// The key needs sys:billing:read to list and render, and sys:billing:manage
// to import. main_test.go runs it against a fake management API.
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

	req := &management.RenderCatalogTemplateRequest{Parameters: parameters(given)}
	if *version != "" {
		req.Version = management.Ptr(*version)
	}
	rendered, err := billing.Templates.Render(ctx, *template, req)
	var apiErr *management.APIError
	switch {
	case errors.Is(err, management.ErrTemplateNotFound):
		return fmt.Errorf("no template %s %s: run with -list", *template, *version)
	case errors.Is(err, management.ErrTemplateParametersInvalid) && errors.As(err, &apiErr):
		for _, d := range apiErr.Details {
			fmt.Fprintf(out, "%s: %s\n", d.Field, d.Message)
		}
		return err
	case err != nil:
		return err
	}

	// create_only: the render adds what the catalog lacks, and every object
	// it has already, with a difference, is a conflict.
	imp := rendered.ImportRequest()
	imp.DryRun = management.Ptr(!*apply)
	plan, err := billing.Import(ctx, imp)
	if errors.Is(err, management.ErrConflict) && errors.As(err, &apiErr) {
		for _, d := range apiErr.Details {
			fmt.Fprintf(out, "conflict %s: %s\n", d.Field, d.Message)
		}
		return err
	}
	if err != nil {
		return err
	}
	for _, c := range plan.Created {
		fmt.Fprintf(out, "create %s %s\n", c.Kind, c.Key)
	}
	for _, c := range plan.Conflicts {
		fmt.Fprintf(out, "conflict %s %s.%s: %s\n", c.Kind, c.Key, c.Field, c.Message)
	}
	switch {
	case len(plan.Conflicts) > 0:
		fmt.Fprintln(out, "the catalog has some of these objects already: nothing was imported")
	case plan.DryRun:
		fmt.Fprintln(out, "a dry run: run again with -apply to import")
	default:
		fmt.Fprintf(out, "imported %d objects\n", len(plan.Created))
	}
	return nil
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
