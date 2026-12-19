package resourcefilter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"

	"github.com/pontivehq/pontive-go/management"
)

// The fields this package knows; any other is unknown_field.
var (
	actionFields    = []string{"kind", "conditions", "suspended_organizations", "via_descendant", "missing_external_id", "reason"}
	answerFields    = append(append([]string(nil), actionFields...), "more_actions")
	conditionFields = []string{"organizations", "subtrees", "resources", "any_organization"}
	entryFields     = []string{"type", "id", "external_id", "include_self", "roles"}
)

// Parse reads an answer of POST /v1/resource-filters, its JSON body as it
// came, and makes no call. It refuses with an [*Error] anything this package
// does not know: a kind other than all, none or conditional (unknown_kind),
// a field it does not know (unknown_field), or a field of the wrong shape
// (invalid_answer), so a later addition to the answer is never read as a
// wider grant. The filter has no ETag: give it the one kept beside the
// answer with [ResourceFilter.WithETag].
func Parse(data []byte) (*ResourceFilter, error) {
	data = bytes.TrimSpace(data)
	if !json.Valid(data) {
		return nil, invalidAnswer("answer", "the answer is not JSON")
	}
	top, obj, err := parseAction(data, "", answerFields)
	if err != nil {
		return nil, err
	}
	f := &ResourceFilter{ActionFilter: *top, moreActions: map[string]*ActionFilter{}}
	if more, ok := obj.get("more_actions"); ok && !isNull(more) {
		actions, err := object(more, "more_actions")
		if err != nil {
			return nil, err
		}
		for _, name := range actions.keys {
			raw, _ := actions.get(name)
			af, _, err := parseAction(raw, "more_actions."+name, actionFields)
			if err != nil {
				return nil, err
			}
			f.moreActions[name] = af
		}
	}
	return f, nil
}

// FromResponse reads an answer of POST /v1/resource-filters already decoded
// by the management client, fetched or cached elsewhere, and makes no call.
// It is refused as [Parse] refuses, but the decoded type keeps no field it
// does not declare, so an unknown field is left out before this sees it:
// read a body you hold with Parse. The filter has no ETag: give it the one
// kept beside the answer with [ResourceFilter.WithETag].
func FromResponse(resp *management.ResourceFilterResponse) (*ResourceFilter, error) {
	data, err := json.Marshal(resp)
	if err != nil {
		return nil, invalidAnswer("answer", "the answer does not encode: "+err.Error())
	}
	return Parse(data)
}

// parseAction reads one action's filter, the answer's own at path "" or one
// of more_actions, in the order @pontive/server checks it, and the object
// it was read from.
func parseAction(raw json.RawMessage, path string, fields []string) (*ActionFilter, *jsonObject, error) {
	name := path
	if name == "" {
		name = "answer"
	}
	obj, err := object(raw, name)
	if err != nil {
		return nil, nil, err
	}
	if err := obj.only(path, fields); err != nil {
		return nil, nil, err
	}

	f := &ActionFilter{}
	kind, ok := obj.get("kind")
	s, isString := stringValue(kind)
	if !ok || !isString {
		return nil, nil, invalidAnswer(join(path, "kind"), "kind is required")
	}
	switch Kind(s) {
	case KindAll, KindNone, KindConditional:
		f.kind = Kind(s)
	default:
		return nil, nil, newError(CodeUnknownKind, join(path, "kind"), `unknown kind "`+s+`"`)
	}

	if f.conditions, err = parseConditions(obj, join(path, "conditions")); err != nil {
		return nil, nil, err
	}
	if f.suspended, err = parseEntries(obj, "suspended_organizations", join(path, "suspended_organizations"), false); err != nil {
		return nil, nil, err
	}
	if f.viaDescendant, err = parseEntries(obj, "via_descendant", join(path, "via_descendant"), false); err != nil {
		return nil, nil, err
	}

	if raw, ok := obj.get("missing_external_id"); ok && !isNull(raw) {
		n, ok := count(raw)
		if !ok {
			return nil, nil, invalidAnswer(join(path, "missing_external_id"), "missing_external_id is not a count")
		}
		f.missingExternalID = n
	}

	if raw, ok := obj.get("reason"); ok && !isNull(raw) {
		s, ok := stringValue(raw)
		if !ok {
			return nil, nil, invalidAnswer(join(path, "reason"), "reason is not a string")
		}
		f.reason = s
	}

	c := f.conditions
	held := c.AnyOrganization || len(c.Organizations)+len(c.Subtrees)+len(c.Resources) > 0
	if f.kind != KindConditional && held {
		return nil, nil, invalidAnswer(join(path, "conditions"), fmt.Sprintf("a filter of kind %s has conditions", f.kind))
	}
	return f, obj, nil
}

func parseConditions(parent *jsonObject, path string) (Conditions, error) {
	raw, ok := parent.get("conditions")
	if !ok || isNull(raw) {
		return Conditions{}, nil
	}
	obj, err := object(raw, path)
	if err != nil {
		return Conditions{}, err
	}
	if err := obj.only(path, conditionFields); err != nil {
		return Conditions{}, err
	}
	var c Conditions
	if raw, ok := obj.get("any_organization"); ok && !isNull(raw) {
		b, ok := boolValue(raw)
		if !ok {
			return Conditions{}, invalidAnswer(join(path, "any_organization"), "any_organization is not a boolean")
		}
		c.AnyOrganization = b
	}
	if c.Organizations, err = parseEntries(obj, "organizations", join(path, "organizations"), false); err != nil {
		return Conditions{}, err
	}
	if c.Subtrees, err = parseEntries(obj, "subtrees", join(path, "subtrees"), true); err != nil {
		return Conditions{}, err
	}
	if c.Resources, err = parseEntries(obj, "resources", join(path, "resources"), false); err != nil {
		return Conditions{}, err
	}
	return c, nil
}

func parseEntries(parent *jsonObject, key, path string, subtree bool) ([]Entry, error) {
	raw, ok := parent.get(key)
	if !ok || isNull(raw) {
		return nil, nil
	}
	if kindOf(raw) != '[' {
		return nil, invalidAnswer(path, path+" is not a list")
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, invalidAnswer(path, path+" is not a list")
	}
	out := make([]Entry, 0, len(items))
	for i, item := range items {
		e, err := parseEntry(item, fmt.Sprintf("%s[%d]", path, i), subtree)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

func parseEntry(raw json.RawMessage, path string, subtree bool) (Entry, error) {
	obj, err := object(raw, path)
	if err != nil {
		return Entry{}, err
	}
	for _, key := range obj.keys {
		if !slices.Contains(entryFields, key) || (key == "include_self" && !subtree) {
			return Entry{}, unknownField(join(path, key))
		}
	}

	var e Entry
	typ, _ := obj.get("type")
	if e.Type, _ = stringValue(typ); e.Type == "" {
		return Entry{}, invalidAnswer(join(path, "type"), "an entry has no type")
	}
	if e.ID, err = optionalString(obj, "id", join(path, "id")); err != nil {
		return Entry{}, err
	}
	if e.ExternalID, err = optionalString(obj, "external_id", join(path, "external_id")); err != nil {
		return Entry{}, err
	}
	if (e.ID == "") == (e.ExternalID == "") {
		return Entry{}, invalidAnswer(path, "an entry is named by exactly one of id and external_id")
	}
	if raw, ok := obj.get("include_self"); ok && !isNull(raw) {
		b, ok := boolValue(raw)
		if !ok {
			return Entry{}, invalidAnswer(join(path, "include_self"), "include_self is not a boolean")
		}
		e.IncludeSelf = b
	}
	if raw, ok := obj.get("roles"); ok && !isNull(raw) {
		var roles []json.RawMessage
		if kindOf(raw) != '[' || json.Unmarshal(raw, &roles) != nil {
			return Entry{}, invalidAnswer(join(path, "roles"), "roles is not a list of strings")
		}
		e.Roles = make([]string, 0, len(roles))
		for _, r := range roles {
			s, ok := stringValue(r)
			if !ok {
				return Entry{}, invalidAnswer(join(path, "roles"), "roles is not a list of strings")
			}
			e.Roles = append(e.Roles, s)
		}
	}
	return e, nil
}

// optionalString is a string field that may be absent, null or "", each
// read as not given.
func optionalString(obj *jsonObject, key, path string) (string, error) {
	raw, ok := obj.get(key)
	if !ok || isNull(raw) {
		return "", nil
	}
	s, ok := stringValue(raw)
	if !ok {
		return "", invalidAnswer(path, path+" is not a string")
	}
	return s, nil
}

// jsonObject is a JSON object's members: its keys in the order they first
// appear, each with its last value, as JavaScript's JSON.parse reads one.
type jsonObject struct {
	keys   []string
	values map[string]json.RawMessage
}

func (o *jsonObject) get(key string) (json.RawMessage, bool) {
	v, ok := o.values[key]
	return v, ok
}

// only refuses the first key not among fields.
func (o *jsonObject) only(path string, fields []string) error {
	for _, key := range o.keys {
		if !slices.Contains(fields, key) {
			return unknownField(join(path, key))
		}
	}
	return nil
}

// object reads raw, valid JSON, as an object; anything else is
// invalid_answer at path.
func object(raw json.RawMessage, path string) (*jsonObject, error) {
	notObject := func() error { return invalidAnswer(path, path+" is not an object") }
	if kindOf(raw) != '{' {
		return nil, notObject()
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return nil, notObject()
	}
	obj := &jsonObject{values: map[string]json.RawMessage{}}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, notObject()
		}
		key, _ := t.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, notObject()
		}
		if _, seen := obj.values[key]; !seen {
			obj.keys = append(obj.keys, key)
		}
		obj.values[key] = v
	}
	return obj, nil
}

// kindOf is the first byte of a JSON value: '{', '[', '"', 't', 'f', 'n',
// or a number's first character.
func kindOf(raw json.RawMessage) byte {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return 0
	}
	return raw[0]
}

func isNull(raw json.RawMessage) bool { return kindOf(raw) == 'n' }

func stringValue(raw json.RawMessage) (string, bool) {
	if kindOf(raw) != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

func boolValue(raw json.RawMessage) (bool, bool) {
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// count reads a JSON number that is a whole number from 0, as JavaScript's
// Number.isInteger does: 2.0 and 2e0 are 2. One past an int32 is refused:
// no answer leaves out that many entries.
func count(raw json.RawMessage) (int, bool) {
	k := kindOf(raw)
	if k != '-' && (k < '0' || k > '9') {
		return 0, false
	}
	n, err := strconv.ParseFloat(string(bytes.TrimSpace(raw)), 64)
	if err != nil || n < 0 || n != math.Trunc(n) || n > math.MaxInt32 {
		return 0, false
	}
	return int(n), true
}

func unknownField(field string) *Error {
	return newError(CodeUnknownField, field, "unknown field "+field)
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}
