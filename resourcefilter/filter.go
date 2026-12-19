package resourcefilter

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
)

// Kind is what a filter admits.
type Kind string

const (
	// KindAll admits every row of the type.
	KindAll Kind = "all"
	// KindNone admits no row.
	KindNone Kind = "none"
	// KindConditional admits the rows its Conditions admit.
	KindConditional Kind = "conditional"
)

// Entry is one anchor of a filter, named by its Pontive ID or by its
// ExternalID: one of the two, as the request's identify_by asked.
type Entry struct {
	Type       string `json:"type"`
	ID         string `json:"id,omitempty"`
	ExternalID string `json:"external_id,omitempty"`
	// IncludeSelf, on a subtree: whether the anchor itself is admitted,
	// which it only is when it is a row of the type asked for.
	IncludeSelf bool `json:"include_self,omitempty"`
	// Roles are the roles held at the anchor that put it in the filter.
	Roles []string `json:"roles,omitempty"`
}

// Conditions are what a conditional filter admits: a row any one of them
// admits.
type Conditions struct {
	// Organizations: rows belonging to one of these organizations; for type
	// org, the organizations themselves.
	Organizations []Entry
	// Subtrees: rows below one of these resources at any depth, and the
	// resource itself where IncludeSelf.
	Subtrees []Entry
	// Resources: these rows, and nothing below them.
	Resources []Entry
	// AnyOrganization: rows belonging to any organization, none of the
	// instance's own.
	AnyOrganization bool
}

// ExplainRow is a row of the copy, under the names [Columns] uses.
type ExplainRow struct {
	// ID is the row's id: its Pontive id, or its external id where the copy
	// names resources by one. "" is not given: Explain refuses it with
	// missing_column when the filter has resources, or a subtree that
	// includes itself.
	ID string
	// Organization is the row's organization: its Pontive id or its
	// external id; nil for a row of the instance's own (NULL in the copy).
	Organization *string
	// Ancestors are the row's ancestors, root side first: Pontive ids, or
	// type:external_id where the copy names resources by external id. nil
	// is not given: Explain refuses it with missing_column when the filter
	// has subtrees. A row with no ancestors gives an empty slice,
	// []string{}.
	Ancestors []string
}

// UnmarshalJSON reads a row from JSON: "id", "organization" and
// "ancestors". An absent "ancestors" is not given (nil); null is none.
// "ancestors" given as a string, such as a JSON column read back as text,
// is refused with invalid_option: it would otherwise match nothing.
func (r *ExplainRow) UnmarshalJSON(data []byte) error {
	var raw struct {
		ID           *string         `json:"id"`
		Organization *string         `json:"organization"`
		Ancestors    json.RawMessage `json:"ancestors"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	row := ExplainRow{Organization: raw.Organization}
	if raw.ID != nil {
		row.ID = *raw.ID
	}
	switch a := bytes.TrimSpace(raw.Ancestors); {
	case len(a) == 0:
	case a[0] == '"':
		return newError(CodeInvalidOption, "ancestors", "the row's ancestors is a list of ids, not a string")
	case string(a) == "null":
		row.Ancestors = []string{}
	default:
		if err := json.Unmarshal(a, &row.Ancestors); err != nil {
			return err
		}
	}
	*r = row
	return nil
}

// Match is the condition that admits a row, an [Explanation]'s Matched.
type Match string

const (
	// MatchAll: the filter admits every row of the type.
	MatchAll Match = "all"
	// MatchAnyOrganization: the filter admits every row belonging to an
	// organization.
	MatchAnyOrganization Match = "any_organization"
	// MatchOrganization: the row belongs to the Entry, one of Organizations.
	MatchOrganization Match = "organization"
	// MatchSubtree: the row is below the Entry, one of Subtrees, or is it.
	MatchSubtree Match = "subtree"
	// MatchResource: the row is the Entry, one of Resources.
	MatchResource Match = "resource"
)

// Explanation is why a row is admitted: the condition, and for an entry,
// the entry with its roles.
type Explanation struct {
	Matched Match `json:"matched"`
	// Entry is the entry that admits the row, with its roles; nil for
	// MatchAll and MatchAnyOrganization.
	Entry *Entry `json:"entry,omitempty"`
}

// ActionFilter is the filter for one permission: the asked action's, which
// a [ResourceFilter] embeds, or one of its more actions. It is immutable and
// safe for concurrent use; its accessors return copies.
type ActionFilter struct {
	kind              Kind
	conditions        Conditions
	suspended         []Entry
	viaDescendant     []Entry
	missingExternalID int
	reason            string
}

// Kind is KindAll, KindNone or KindConditional.
func (f *ActionFilter) Kind() Kind { return f.kind }

// Conditions are what a KindConditional filter admits; empty for the other
// kinds.
func (f *ActionFilter) Conditions() Conditions {
	c := f.conditions
	return Conditions{
		Organizations:   cloneEntries(c.Organizations),
		Subtrees:        cloneEntries(c.Subtrees),
		Resources:       cloneEntries(c.Resources),
		AnyOrganization: c.AnyOrganization,
	}
}

// SuspendedOrganizations are, with KindAll or AnyOrganization, the
// suspended organizations, whose rows never match.
func (f *ActionFilter) SuspendedOrganizations() []Entry { return cloneEntries(f.suspended) }

// ViaDescendant are, with include_ancestors, the rows above what is
// admitted. They grant nothing and never enter the SQL.
func (f *ActionFilter) ViaDescendant() []Entry { return cloneEntries(f.viaDescendant) }

// MissingExternalID is, with identify_by external_id, how many entries had
// none and were left out.
func (f *ActionFilter) MissingExternalID() int { return f.missingExternalID }

// Reason is, with KindNone, why: principal_inactive or delegation_inactive;
// "" when there is none.
func (f *ActionFilter) Reason() string { return f.reason }

// Explain says which condition admits row, or nil if none does. The row's
// values are under [Columns]' names; a condition the filter holds needs its
// value, or Explain returns missing_column: Ancestors for subtrees, ID for
// resources and a subtree that includes itself. Why a row is not admitted
// is POST /v1/authz/explain for that row.
func (f *ActionFilter) Explain(row ExplainRow) (*Explanation, error) {
	suspended := make(map[string]bool, len(f.suspended))
	for _, e := range f.suspended {
		suspended[plainValue(e)] = true
	}
	inSuspended := func() bool { return row.Organization != nil && suspended[*row.Organization] }

	switch f.kind {
	case KindNone:
		return nil, nil
	case KindAll:
		if len(suspended) == 0 || !inSuspended() {
			return &Explanation{Matched: MatchAll}, nil
		}
		return nil, nil
	}

	c := f.conditions
	if len(c.Subtrees) > 0 && row.Ancestors == nil {
		return nil, missingRowValue("ancestors")
	}
	if (len(c.Resources) > 0 || slices.ContainsFunc(c.Subtrees, func(e Entry) bool { return e.IncludeSelf })) && row.ID == "" {
		return nil, missingRowValue("id")
	}

	if c.AnyOrganization && row.Organization != nil && !inSuspended() {
		return &Explanation{Matched: MatchAnyOrganization}, nil
	}
	for _, e := range c.Organizations {
		if row.Organization != nil && plainValue(e) == *row.Organization {
			return explained(MatchOrganization, e), nil
		}
	}
	for _, e := range c.Subtrees {
		if slices.Contains(row.Ancestors, subtreeValue(e)) || (e.IncludeSelf && row.ID != "" && plainValue(e) == row.ID) {
			return explained(MatchSubtree, e), nil
		}
	}
	for _, e := range c.Resources {
		if row.ID != "" && plainValue(e) == row.ID {
			return explained(MatchResource, e), nil
		}
	}
	return nil, nil
}

// ResourceFilter is a resource filter (pontive-spec 60): the asked action's
// filter, which it embeds, and one per further action in more_actions. [Get]
// asks for one; [FromResponse] and [Parse] read an answer already in hand.
// It is immutable and safe for concurrent use, so a cached filter may be
// shared.
type ResourceFilter struct {
	ActionFilter
	moreActions map[string]*ActionFilter
	etag        string
}

// MoreActions are the filters of the further permissions asked in
// context.more_actions, by their key. The map is a copy.
func (f *ResourceFilter) MoreActions() map[string]*ActionFilter { return maps.Clone(f.moreActions) }

// ETag is the answer's ETag, which [GetOptions].Previous revalidates with;
// "" when the answer came without one.
func (f *ResourceFilter) ETag() string { return f.etag }

// WithETag is a copy of the filter with etag as its ETag, for an answer read
// with [FromResponse] or [Parse] whose ETag was kept beside it.
func (f *ResourceFilter) WithETag(etag string) *ResourceFilter {
	c := *f
	c.etag = etag
	return &c
}

// Action is the filter of one of more_actions; an action not among them is
// unknown_action.
func (f *ResourceFilter) Action(name string) (*ActionFilter, error) {
	af, ok := f.moreActions[name]
	if !ok {
		return nil, newError(CodeUnknownAction, name, `"`+name+`" is not among the answer's more_actions`)
	}
	return af, nil
}

// Explain says why row is admitted for the asked action, or, given one
// action, for that one of more_actions; nil if it is not. See
// [ActionFilter.Explain].
func (f *ResourceFilter) Explain(row ExplainRow, action ...string) (*Explanation, error) {
	switch len(action) {
	case 0:
		return f.ActionFilter.Explain(row)
	case 1:
		af, err := f.Action(action[0])
		if err != nil {
			return nil, err
		}
		return af.Explain(row)
	}
	return nil, invalidOption("action", "explain takes at most one action")
}

// subtreeValue is the value a subtree matches in a row's ancestors: the
// Pontive id, or type:external_id.
func subtreeValue(e Entry) string {
	if e.ID != "" {
		return e.ID
	}
	return e.Type + ":" + e.ExternalID
}

// plainValue is the value an entry matches in an id or organization
// column: its Pontive id or its external id.
func plainValue(e Entry) string {
	if e.ID != "" {
		return e.ID
	}
	return e.ExternalID
}

func explained(m Match, e Entry) *Explanation {
	e.Roles = slices.Clone(e.Roles)
	return &Explanation{Matched: m, Entry: &e}
}

func missingRowValue(key string) *Error {
	return newError(CodeMissingColumn, key, "explain needs the row's "+key)
}

func cloneEntries(es []Entry) []Entry {
	if es == nil {
		return nil
	}
	out := make([]Entry, len(es))
	for i, e := range es {
		e.Roles = slices.Clone(e.Roles)
		out[i] = e
	}
	return out
}
