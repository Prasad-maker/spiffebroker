package devissuer_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Prasad-maker/spiffebroker/internal/attest"
	"github.com/Prasad-maker/spiffebroker/internal/devissuer"
	"github.com/Prasad-maker/spiffebroker/internal/domain"
)

func TestTokensAttest(t *testing.T) {
	iss, err := devissuer.New("http://devissuer.test", "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(iss.Handler())
	defer srv.Close()

	post := func(path, secret, body string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out["token"]
	}
	if code, _ := post("/token/kubernetes", "wrong", `{}`); code != http.StatusUnauthorized {
		t.Fatalf("minting without the secret: %d", code)
	}
	code, tok := post("/token/kubernetes", "s3cret", `{"namespace":"payments","service_account":"api","audience":"spiffe://acme.test"}`)
	if code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}

	resp, err := http.Get(srv.URL + "/jwks")
	if err != nil {
		t.Fatal(err)
	}
	var jwks json.RawMessage
	_ = json.NewDecoder(resp.Body).Decode(&jwks)
	resp.Body.Close()
	v := attest.NewVerifier(attest.Options{Leeway: time.Second})
	ev, err := v.Verify(context.Background(), domain.TrustSource{ID: uuid.New(), Kind: domain.TrustSourceKubernetes,
		Issuer: "http://devissuer.test", Audience: "spiffe://acme.test", JWKS: jwks}, tok)
	if err != nil || !slices.Contains(ev.Selectors, "k8s:sa:api") || !slices.Contains(ev.Selectors, "k8s:ns:payments") {
		t.Fatalf("Verify = %+v, %v", ev, err)
	}

	_, oidc := post("/token/oidc", "s3cret", `{"sub":"repo:acme/app","audience":"spiffe://acme.test","claims":{"repository":"acme/app"},"unique_id":true}`)
	ev, err = v.Verify(context.Background(), domain.TrustSource{ID: uuid.New(), Kind: domain.TrustSourceOIDC, Issuer: "http://devissuer.test",
		Audience: "spiffe://acme.test", JWKS: jwks, SelectorClaims: []string{"repository"}, SingleUse: true}, oidc)
	if err != nil || !slices.Contains(ev.Selectors, "oidc:repository:acme/app") || ev.TokenID == "" {
		t.Fatalf("Verify OIDC = %+v, %v", ev, err)
	}
}
