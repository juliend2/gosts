// Package fakeidp is a minimal in-process OIDC provider that auto-approves
// every authorization request for a single static test user. It backs the
// hermetic end-to-end tests and the cmd/fakeidp development binary; it must
// never be used in production.
package fakeidp

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

const keyID = "fake-idp-key"

// IdP serves discovery, authorize, token and JWKS endpoints for one
// registered client. The issuer must be set to the public base URL the IdP
// is reached on before serving requests.
type IdP struct {
	ClientID     string
	ClientSecret string

	// Claims of the static test user returned in every id_token.
	UserSub   string
	UserEmail string
	UserName  string

	key *rsa.PrivateKey

	mu     sync.Mutex
	issuer string
	codes  map[string]bool
}

func New(clientID, clientSecret string) (*IdP, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &IdP{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		UserSub:      "upstream-user-1",
		UserEmail:    "ada@example.com",
		UserName:     "Ada Lovelace",
		key:          key,
		codes:        make(map[string]bool),
	}, nil
}

// SetIssuer sets the public base URL; needed separately from New because
// httptest servers only know their URL after starting.
func (f *IdP) SetIssuer(issuer string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.issuer = issuer
}

func (f *IdP) Issuer() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.issuer
}

func (f *IdP) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("/authorize", f.authorize)
	mux.HandleFunc("/token", f.token)
	mux.HandleFunc("/keys", f.keys)
	return mux
}

func (f *IdP) discovery(w http.ResponseWriter, r *http.Request) {
	issuer := f.Issuer()
	writeJSON(w, &oidc.DiscoveryConfiguration{
		Issuer:                            issuer,
		AuthorizationEndpoint:             issuer + "/authorize",
		TokenEndpoint:                     issuer + "/token",
		JwksURI:                           issuer + "/keys",
		ResponseTypesSupported:            []string{"code"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"RS256"},
		ScopesSupported:                   []string{"openid", "profile", "email"},
		GrantTypesSupported:               []oidc.GrantType{oidc.GrantTypeCode},
		TokenEndpointAuthMethodsSupported: []oidc.AuthMethod{oidc.AuthMethodBasic, oidc.AuthMethodPost},
	})
}

// authorize auto-approves the static test user and redirects straight back.
func (f *IdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != f.ClientID {
		http.Error(w, "unknown client", http.StatusBadRequest)
		return
	}
	redirectURI, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	code := fmt.Sprintf("fake-code-%d", time.Now().UnixNano())
	f.mu.Lock()
	f.codes[code] = true
	f.mu.Unlock()

	params := redirectURI.Query()
	params.Set("code", code)
	params.Set("state", q.Get("state"))
	redirectURI.RawQuery = params.Encode()
	http.Redirect(w, r, redirectURI.String(), http.StatusFound)
}

func (f *IdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	clientID, secret, ok := r.BasicAuth()
	if !ok {
		clientID, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	if clientID != f.ClientID || secret != f.ClientSecret {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"invalid_client"}`)
		return
	}
	code := r.PostFormValue("code")
	f.mu.Lock()
	valid := f.codes[code]
	delete(f.codes, code)
	f.mu.Unlock()
	if r.PostFormValue("grant_type") != "authorization_code" || !valid {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
		return
	}

	writeJSON(w, map[string]any{
		"access_token": "fake-upstream-access-token",
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     f.signIDToken(),
	})
}

func (f *IdP) signIDToken() string {
	now := time.Now()
	claims := map[string]any{
		"iss":            f.Issuer(),
		"sub":            f.UserSub,
		"aud":            []string{f.ClientID},
		"exp":            now.Add(time.Hour).Unix(),
		"iat":            now.Add(-10 * time.Second).Unix(),
		"email":          f.UserEmail,
		"email_verified": true,
		"name":           f.UserName,
		"given_name":     "Ada",
		"family_name":    "Lovelace",
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.RS256,
		Key:       &jose.JSONWebKey{Key: f.key, KeyID: keyID},
	}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		panic(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		panic(err)
	}
	token, err := jws.CompactSerialize()
	if err != nil {
		panic(err)
	}
	return token
}

func (f *IdP) keys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key:       &f.key.PublicKey,
		KeyID:     keyID,
		Algorithm: string(jose.RS256),
		Use:       "sig",
	}}})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		panic(err)
	}
}
