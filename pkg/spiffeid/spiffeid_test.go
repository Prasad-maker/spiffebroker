package spiffeid_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
)

func TestFromString(t *testing.T) {
	tests := []struct {
		in      string
		wantErr error
		td      string
		path    string
	}{
		{in: "spiffe://example.org", td: "example.org"},
		{in: "spiffe://example.org/ns/payments/sa/api", td: "example.org", path: "/ns/payments/sa/api"},
		{in: "spiffe://a-b_c.d9/Seg.With-Mixed_Case9", td: "a-b_c.d9", path: "/Seg.With-Mixed_Case9"},
		{in: "", wantErr: spiffeid.ErrEmpty},
		{in: "https://example.org/x", wantErr: spiffeid.ErrScheme},
		{in: "SPIFFE://example.org", wantErr: spiffeid.ErrScheme},
		{in: "spiffe://", wantErr: spiffeid.ErrMissingTrustDomain},
		{in: "spiffe:///path", wantErr: spiffeid.ErrMissingTrustDomain},
		{in: "spiffe://Example.org", wantErr: spiffeid.ErrTrustDomainChar},
		{in: "spiffe://example.org:8443/x", wantErr: spiffeid.ErrTrustDomainChar},
		{in: "spiffe://user@example.org/x", wantErr: spiffeid.ErrTrustDomainChar},
		{in: "spiffe://example.org/", wantErr: spiffeid.ErrTrailingSlash},
		{in: "spiffe://example.org/a/", wantErr: spiffeid.ErrTrailingSlash},
		{in: "spiffe://example.org//a", wantErr: spiffeid.ErrEmptySegment},
		{in: "spiffe://example.org/a//b", wantErr: spiffeid.ErrEmptySegment},
		{in: "spiffe://example.org/a/./b", wantErr: spiffeid.ErrDotSegment},
		{in: "spiffe://example.org/a/..", wantErr: spiffeid.ErrDotSegment},
		{in: "spiffe://example.org/a%2Fb", wantErr: spiffeid.ErrPathSegmentChar},
		{in: "spiffe://example.org/a?b=c", wantErr: spiffeid.ErrPathSegmentChar},
		{in: "spiffe://example.org/a#frag", wantErr: spiffeid.ErrPathSegmentChar},
		{in: "spiffe://example.org/" + strings.Repeat("a", spiffeid.MaxIDLength), wantErr: spiffeid.ErrTooLong},
		{in: "spiffe://" + strings.Repeat("a", 256), wantErr: spiffeid.ErrTrustDomainTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			id, err := spiffeid.FromString(tt.in)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("FromString(%q) error = %v, want %v", tt.in, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("FromString(%q): %v", tt.in, err)
			}
			if got := id.TrustDomain().String(); got != tt.td {
				t.Errorf("trust domain = %q, want %q", got, tt.td)
			}
			if id.Path() != tt.path {
				t.Errorf("path = %q, want %q", id.Path(), tt.path)
			}
			if id.String() != tt.in {
				t.Errorf("String() = %q, want the input back", id.String())
			}
		})
	}
}

func TestTrustDomainFromString(t *testing.T) {
	for _, in := range []string{"example.org", "spiffe://example.org"} {
		td, err := spiffeid.TrustDomainFromString(in)
		if err != nil || td.String() != "example.org" || td.IDString() != "spiffe://example.org" {
			t.Errorf("TrustDomainFromString(%q) = %v, %v", in, td, err)
		}
	}
	if _, err := spiffeid.TrustDomainFromString("spiffe://example.org/workload"); !errors.Is(err, spiffeid.ErrNotTrustDomainScope) {
		t.Errorf("an ID with a path was accepted as a trust domain: %v", err)
	}
	if _, err := spiffeid.TrustDomainFromString("Example.org"); !errors.Is(err, spiffeid.ErrTrustDomainChar) {
		t.Errorf("uppercase trust domain accepted: %v", err)
	}
}

func TestFromSegmentsAndMembership(t *testing.T) {
	td := spiffeid.RequireTrustDomain("acme.test")
	id, err := spiffeid.FromSegments(td, "ns", "payments", "sa", "api")
	if err != nil {
		t.Fatal(err)
	}
	if id.String() != "spiffe://acme.test/ns/payments/sa/api" {
		t.Fatalf("got %s", id)
	}
	if !id.MemberOf(td) || id.MemberOf(spiffeid.RequireTrustDomain("other.test")) {
		t.Error("MemberOf is wrong")
	}
	if _, err := spiffeid.FromSegments(td, "a/b"); !errors.Is(err, spiffeid.ErrPathSegmentChar) {
		t.Errorf("segment with '/' accepted: %v", err)
	}
	if _, err := spiffeid.FromSegments(td, ".."); !errors.Is(err, spiffeid.ErrDotSegment) {
		t.Errorf("'..' segment accepted: %v", err)
	}
	if _, err := spiffeid.FromPath(spiffeid.TrustDomain{}, "/x"); !errors.Is(err, spiffeid.ErrMissingTrustDomain) {
		t.Errorf("zero trust domain accepted: %v", err)
	}
	if _, err := spiffeid.FromPath(td, "x"); !errors.Is(err, spiffeid.ErrPathNotAbsolute) {
		t.Errorf("relative path accepted: %v", err)
	}
}

func TestTextRoundTrip(t *testing.T) {
	in := spiffeid.RequireFromString("spiffe://acme.test/ci/deployer")
	b, _ := in.MarshalText()
	var out spiffeid.ID
	if err := out.UnmarshalText(b); err != nil || out != in {
		t.Fatalf("round trip = %v, %v", out, err)
	}
	if err := out.UnmarshalText([]byte("spiffe://acme.test/")); err == nil {
		t.Fatal("invalid ID unmarshalled")
	}
}
