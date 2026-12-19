package resourcefilter

// The codes of an [*Error]. Every helper fails closed: a field or a kind it
// does not know, or a condition it cannot render, is refused instead of
// being left out (pontive-spec 60 D13).
const (
	// CodeUnknownKind: the answer's kind is not all, none or conditional.
	CodeUnknownKind = "unknown_kind"
	// CodeUnknownField: the answer has a field this package does not know.
	CodeUnknownField = "unknown_field"
	// CodeInvalidAnswer: a field has the wrong shape, an entry is named both
	// by id and by external_id or by neither, all or none comes with
	// conditions, or the answer is not JSON.
	CodeInvalidAnswer = "invalid_answer"
	// CodeMissingColumn: a condition needs a column (or a row value, for
	// Explain) the mapping does not give.
	CodeMissingColumn = "missing_column"
	// CodeUnmappedType: a subtree's type is not the one the Hierarchy table
	// holds.
	CodeUnmappedType = "unmapped_type"
	// CodeUnknownAction: an action that is not among the answer's
	// more_actions.
	CodeUnknownAction = "unknown_action"
	// CodeInvalidOption: an option is missing or malformed.
	CodeInvalidOption = "invalid_option"
)

// Error is why a resource filter, or what was asked of it, was refused.
// Match it with errors.As:
//
//	var rfErr *resourcefilter.Error
//	if errors.As(err, &rfErr) && rfErr.Code == resourcefilter.CodeMissingColumn { … }
type Error struct {
	// Code is why: one of the Code constants, such as CodeMissingColumn.
	Code string
	// Field is the field, column or option at fault: a path in the answer,
	// as conditions.subtrees[0].include_self, a row value for Explain, as
	// ancestors, or an option, as Columns.Ancestors.
	Field string
	// Message says what is wrong.
	Message string
}

func (e *Error) Error() string { return "pontive: resource filter: " + e.Message }

func newError(code, field, message string) *Error {
	return &Error{Code: code, Field: field, Message: message}
}

func invalidAnswer(field, message string) *Error {
	return newError(CodeInvalidAnswer, field, message)
}

func invalidOption(field, message string) *Error {
	return newError(CodeInvalidOption, field, message)
}
