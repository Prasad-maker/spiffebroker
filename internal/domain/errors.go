// Package domain holds SpiffeBroker's entities, value objects and typed
// errors. It depends on no transport or storage code.
package domain

import (
	"errors"
	"fmt"
	"strings"
)

// ErrorKind classifies errors so the transport can map them to status codes
// without inspecting messages.
type ErrorKind uint8

const (
	KindInternal ErrorKind = iota
	KindInvalid
	KindNotFound
	KindConflict
	KindUnauthenticated
	KindForbidden
	KindFailedPrecondition
	KindUnavailable
)

func (k ErrorKind) String() string {
	switch k {
	case KindInvalid:
		return "invalid_argument"
	case KindNotFound:
		return "not_found"
	case KindConflict:
		return "conflict"
	case KindUnauthenticated:
		return "unauthenticated"
	case KindForbidden:
		return "forbidden"
	case KindFailedPrecondition:
		return "failed_precondition"
	case KindUnavailable:
		return "unavailable"
	}
	return "internal"
}

// FieldError describes one invalid input field.
type FieldError struct {
	Field   string
	Message string
}

// Error is the typed error of the domain and service layers. Reason is a
// stable snake_case code that clients can branch on.
type Error struct {
	Kind    ErrorKind
	Reason  string
	Message string
	Fields  []FieldError
	Err     error
}

func (e *Error) Error() string {
	if e.Err != nil && !strings.Contains(e.Message, e.Err.Error()) {
		return fmt.Sprintf("%s: %v", e.Message, e.Err)
	}
	return e.Message
}

func (e *Error) Unwrap() error { return e.Err }

// Invalid reports a request that can never succeed as sent.
func Invalid(reason, message string, fields ...FieldError) *Error {
	return &Error{Kind: KindInvalid, Reason: reason, Message: message, Fields: fields}
}

// NotFound reports a missing resource, e.g. NotFound("entry").
func NotFound(resource string) *Error {
	return &Error{Kind: KindNotFound, Reason: resource + "_not_found", Message: resource + " not found"}
}

// Conflict reports a clash with existing state.
func Conflict(reason, message string) *Error {
	return &Error{Kind: KindConflict, Reason: reason, Message: message}
}

// Unauthenticated reports a missing or invalid credential; cause stays in
// server logs only.
func Unauthenticated(reason, message string, cause error) *Error {
	return &Error{Kind: KindUnauthenticated, Reason: reason, Message: message, Err: cause}
}

// Forbidden reports an authenticated caller that may not do this.
func Forbidden(reason, message string) *Error {
	return &Error{Kind: KindForbidden, Reason: reason, Message: message}
}

// FailedPrecondition reports a request the current state does not allow.
func FailedPrecondition(reason, message string) *Error {
	return &Error{Kind: KindFailedPrecondition, Reason: reason, Message: message}
}

// Unavailable reports a transient failure worth retrying.
func Unavailable(message string, cause error) *Error {
	return &Error{Kind: KindUnavailable, Reason: "unavailable", Message: message, Err: cause}
}

// KindOf returns err's kind, KindInternal for untyped errors.
func KindOf(err error) ErrorKind {
	var de *Error
	if errors.As(err, &de) {
		return de.Kind
	}
	return KindInternal
}

// ReasonOf returns err's reason code, "internal" for untyped errors.
func ReasonOf(err error) string {
	var de *Error
	if errors.As(err, &de) && de.Reason != "" {
		return de.Reason
	}
	return "internal"
}

// IsReason reports whether err is a domain error with the given reason.
func IsReason(err error, reason string) bool {
	var de *Error
	return errors.As(err, &de) && de.Reason == reason
}

// Validator accumulates field errors.
type Validator struct {
	fields []FieldError
}

// Check records message for field when ok is false.
func (v *Validator) Check(ok bool, field, message string) {
	if !ok {
		v.fields = append(v.fields, FieldError{Field: field, Message: message})
	}
}

// Err returns an Invalid error listing every failed check, or nil.
func (v *Validator) Err(message string) error {
	if len(v.fields) == 0 {
		return nil
	}
	return Invalid("validation_failed", message, v.fields...)
}
