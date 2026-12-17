package management

// The catalog templates billing renders (pontive-spec 57 §7.1, §7.2), the
// template of Billing.Catalog.Templates.Render and of [TemplateImportRequest].
const (
	// TemplateAICreditsStarter is prepaid AI credits over token meters,
	// priced per model from the providers' list prices, with a free plan, a
	// per-seat plan and an agents add-on. billing/ai's PresetStarter meters
	// calls against it.
	TemplateAICreditsStarter = "ai_credits_starter"
)

// The modes of a catalog import, an ImportCatalogRequest's Mode.
const (
	// ImportModeApply creates what is new and changes what differs, the
	// default.
	ImportModeApply = "apply"
	// ImportModeCreateOnly creates what is new only: an object of the
	// document that exists with a difference is a conflict, one per field,
	// so a rendered template never changes what the catalog has.
	ImportModeCreateOnly = "create_only"
)

// The types of a catalog template's parameter, a CatalogTemplateParameter's
// Type.
const (
	TemplateParameterString    = "string"
	TemplateParameterDecimal   = "decimal"
	TemplateParameterInteger   = "integer"
	TemplateParameterBoolean   = "boolean"
	TemplateParameterCurrency  = "currency"
	TemplateParameterKeyPrefix = "key_prefix"
	TemplateParameterEnum      = "enum"
	TemplateParameterEnumList  = "enum_list"
)

// Parameter is the template's parameter by key, nil when it has none.
func (t *CatalogTemplate) Parameter(key string) *CatalogTemplateParameter {
	if t == nil {
		return nil
	}
	for i := range t.Parameters {
		if t.Parameters[i].Key == key {
			return &t.Parameters[i]
		}
	}
	return nil
}

// ImportRequest is the request that imports the rendered document with mode
// create_only, the mode a render is imported with. DryRun is unset, which
// the API takes as true: it plans and applies nothing. Set it to Ptr(false)
// to apply the plan.
func (r *RenderCatalogTemplateResponse) ImportRequest() *ImportCatalogRequest {
	return &ImportCatalogRequest{Document: r.Document, Mode: Ptr(ImportModeCreateOnly)}
}

// TemplateImportRequest is the request that imports the catalog template key
// by reference, rendered with parameters: billing renders it as
// Billing.Catalog.Templates.Render does and imports what it rendered, so the
// document never passes through the caller. A parameter left out takes its
// default.
//
// Its mode is create_only, as [RenderCatalogTemplateResponse.ImportRequest]'s
// is; set Mode to Ptr(ImportModeApply) to update what the catalog has, such
// as to a newer version with the parameters of the newest of
// Billing.Catalog.Templates.ListImports for the key prefix. Template.Version
// is unset, the latest, and DryRun is unset, which the API takes as true. An
// apply that is not a dry run must name its version, so what the dry run
// planned is what applies: plan first, then pin the version the plan's
// Template echoes and set DryRun to Ptr(false).
//
//	req := management.TemplateImportRequest(management.TemplateAICreditsStarter, map[string]any{"currency": "EUR"})
//	plan, err := client.Billing.Catalog.Import(ctx, req) // a dry run of the latest version
//	…
//	req.Template.Version = management.Ptr(plan.Template.Version)
//	req.DryRun = management.Ptr(false)
//	_, err = client.Billing.Catalog.Import(ctx, req)
func TemplateImportRequest(key string, parameters map[string]any) *ImportCatalogRequest {
	return &ImportCatalogRequest{
		Template: &CatalogTemplateReferenceInput{Key: Ptr(key), Parameters: parameters},
		Mode:     Ptr(ImportModeCreateOnly),
	}
}
