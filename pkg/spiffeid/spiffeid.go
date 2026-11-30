// Package spiffeid parses and validates SPIFFE IDs and trust domain names
// as defined by the SPIFFE ID standard:
//
//	spiffe://<trust-domain>[/<segment>...]
//
// Trust domain names use lowercase letters, digits, dots, dashes and
// underscores. Path segments add uppercase letters. Empty, "." and ".."
// segments, trailing slashes, percent-encoding, ports, user info, queries
// and fragments are all rejected, so every valid ID has exactly one string
// form and IDs can be compared as strings.
package spiffeid

import (
	"errors"
	"net/url"
	"strings"
)

const (
	scheme = "spiffe://"

	// MaxIDLength is the longest SPIFFE ID the standard allows, in bytes.
	MaxIDLength = 2048
	// MaxTrustDomainLength is the longest trust domain name, in bytes.
	MaxTrustDomainLength = 255
)

var (
	ErrEmpty               = errors.New("spiffeid: empty")
	ErrScheme              = errors.New(`spiffeid: scheme must be "spiffe"`)
	ErrMissingTrustDomain  = errors.New("spiffeid: missing trust domain")
	ErrTrustDomainChar     = errors.New("spiffeid: trust domain may only contain lowercase letters, digits, '.', '-' and '_'")
	ErrTrustDomainTooLong  = errors.New("spiffeid: trust domain longer than 255 bytes")
	ErrPathSegmentChar     = errors.New("spiffeid: path segments may only contain letters, digits, '.', '-' and '_'")
	ErrEmptySegment        = errors.New("spiffeid: path contains an empty segment")
	ErrDotSegment          = errors.New("spiffeid: path contains a '.' or '..' segment")
	ErrTrailingSlash       = errors.New("spiffeid: path has a trailing slash")
	ErrPathNotAbsolute     = errors.New("spiffeid: path must start with '/'")
	ErrTooLong             = errors.New("spiffeid: longer than 2048 bytes")
	ErrNotTrustDomainScope = errors.New("spiffeid: expected a trust domain, got an ID with a path")
)

// TrustDomain is a validated trust domain name. The zero value is not a
// valid trust domain; check IsZero.
type TrustDomain struct {
	name string
}

// TrustDomainFromString parses a trust domain name, such as "example.org",
// or the SPIFFE ID of a trust domain, such as "spiffe://example.org".
func TrustDomainFromString(s string) (TrustDomain, error) {
	if rest, ok := strings.CutPrefix(s, scheme); ok {
		id, err := FromString(s)
		if err != nil {
			return TrustDomain{}, err
		}
		if id.path != "" {
			return TrustDomain{}, ErrNotTrustDomainScope
		}
		return TrustDomain{name: rest}, nil
	}
	if err := validateTrustDomain(s); err != nil {
		return TrustDomain{}, err
	}
	return TrustDomain{name: s}, nil
}

// RequireTrustDomain is TrustDomainFromString for constants; it panics on
// invalid input.
func RequireTrustDomain(s string) TrustDomain {
	td, err := TrustDomainFromString(s)
	if err != nil {
		panic(err)
	}
	return td
}

// String returns the trust domain name.
func (td TrustDomain) String() string { return td.name }

// IDString returns the SPIFFE ID of the trust domain itself.
func (td TrustDomain) IDString() string { return scheme + td.name }

// ID returns the SPIFFE ID of the trust domain itself.
func (td TrustDomain) ID() ID { return ID{td: td} }

// IsZero reports whether td is the zero value.
func (td TrustDomain) IsZero() bool { return td.name == "" }

// MarshalText implements encoding.TextMarshaler.
func (td TrustDomain) MarshalText() ([]byte, error) { return []byte(td.name), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (td *TrustDomain) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*td = TrustDomain{}
		return nil
	}
	parsed, err := TrustDomainFromString(string(b))
	if err != nil {
		return err
	}
	*td = parsed
	return nil
}

// ID is a validated SPIFFE ID. The zero value is not a valid ID; check
// IsZero.
type ID struct {
	td   TrustDomain
	path string // "" or "/seg[/seg...]"
}

// FromString parses a SPIFFE ID.
func FromString(s string) (ID, error) {
	switch {
	case s == "":
		return ID{}, ErrEmpty
	case len(s) > MaxIDLength:
		return ID{}, ErrTooLong
	}
	rest, ok := strings.CutPrefix(s, scheme)
	if !ok {
		return ID{}, ErrScheme
	}
	name, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		name, path = rest[:i], rest[i:]
	}
	if err := validateTrustDomain(name); err != nil {
		return ID{}, err
	}
	if err := validatePath(path); err != nil {
		return ID{}, err
	}
	return ID{td: TrustDomain{name: name}, path: path}, nil
}

// RequireFromString is FromString for constants; it panics on invalid input.
func RequireFromString(s string) ID {
	id, err := FromString(s)
	if err != nil {
		panic(err)
	}
	return id
}

// FromPath returns the ID with the given absolute path ("/a/b", or "" for
// the trust domain itself) in td.
func FromPath(td TrustDomain, path string) (ID, error) {
	if td.IsZero() {
		return ID{}, ErrMissingTrustDomain
	}
	if err := validatePath(path); err != nil {
		return ID{}, err
	}
	if len(scheme)+len(td.name)+len(path) > MaxIDLength {
		return ID{}, ErrTooLong
	}
	return ID{td: td, path: path}, nil
}

// FromSegments joins path segments into an ID in td. A segment containing
// '/' is rejected rather than split.
func FromSegments(td TrustDomain, segments ...string) (ID, error) {
	var b strings.Builder
	for _, s := range segments {
		if strings.Contains(s, "/") {
			return ID{}, ErrPathSegmentChar
		}
		b.WriteByte('/')
		b.WriteString(s)
	}
	return FromPath(td, b.String())
}

// String returns the canonical form of the ID.
func (id ID) String() string {
	if id.IsZero() {
		return ""
	}
	return scheme + id.td.name + id.path
}

// TrustDomain returns the trust domain the ID belongs to.
func (id ID) TrustDomain() TrustDomain { return id.td }

// Path returns the ID's path, "" for a trust domain ID.
func (id ID) Path() string { return id.path }

// IsZero reports whether id is the zero value.
func (id ID) IsZero() bool { return id.td.IsZero() }

// MemberOf reports whether the ID belongs to td.
func (id ID) MemberOf(td TrustDomain) bool { return !id.IsZero() && id.td == td }

// URL returns the ID as a URL, for X.509 URI SANs.
func (id ID) URL() *url.URL { return &url.URL{Scheme: "spiffe", Host: id.td.name, Path: id.path} }

// MarshalText implements encoding.TextMarshaler.
func (id ID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (id *ID) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*id = ID{}
		return nil
	}
	parsed, err := FromString(string(b))
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

func validateTrustDomain(name string) error {
	switch {
	case name == "":
		return ErrMissingTrustDomain
	case len(name) > MaxTrustDomainLength:
		return ErrTrustDomainTooLong
	}
	for i := 0; i < len(name); i++ {
		if !isTrustDomainChar(name[i]) {
			return ErrTrustDomainChar
		}
	}
	return nil
}

func validatePath(path string) error {
	if path == "" {
		return nil
	}
	if path[0] != '/' {
		return ErrPathNotAbsolute
	}
	segStart := 1
	for i := 1; i <= len(path); i++ {
		if i < len(path) && path[i] != '/' {
			if !isPathChar(path[i]) {
				return ErrPathSegmentChar
			}
			continue
		}
		switch seg := path[segStart:i]; {
		case seg == "" && i == len(path):
			return ErrTrailingSlash
		case seg == "":
			return ErrEmptySegment
		case seg == "." || seg == "..":
			return ErrDotSegment
		}
		segStart = i + 1
	}
	return nil
}

func isTrustDomainChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
}

func isPathChar(c byte) bool {
	return isTrustDomainChar(c) || c >= 'A' && c <= 'Z'
}
