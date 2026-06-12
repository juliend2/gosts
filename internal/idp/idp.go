// Package idp is a small interactive OIDC identity provider with an HTML
// login page, meant as a development upstream for the STS. Credentials are
// compared in plaintext and all state lives in memory; it must never be used
// in production.
package idp

import (
	"crypto/rand"
	"crypto/rsa"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

const (
	keyID = "dev-idp-key"

	authRequestTTL = 10 * time.Minute
	codeTTL        = 5 * time.Minute
)

//go:embed templates/login.html
var templateFS embed.FS

var loginTemplate = template.Must(template.ParseFS(templateFS, "templates/login.html"))

// User is a demo account the login form accepts. The password is stored and
// compared in plaintext — acceptable only because this is a dev-only tool.
type User struct {
	Username string
	Password string

	Sub           string
	Email         string
	EmailVerified bool
	Name          string
	GivenName     string
	FamilyName    string
}

// DefaultUsers returns the demo accounts the binary and the tests share.
func DefaultUsers() []User {
	return []User{
		{
			Username: "ada", Password: "lovelace",
			Sub: "idp-user-ada", Email: "ada@example.com", EmailVerified: true,
			Name: "Ada Lovelace", GivenName: "Ada", FamilyName: "Lovelace",
		},
		{
			Username: "grace", Password: "hopper",
			Sub: "idp-user-grace", Email: "grace@example.com", EmailVerified: true,
			Name: "Grace Hopper", GivenName: "Grace", FamilyName: "Hopper",
		},
	}
}

// authRequest is a pending /authorize request waiting for the user to log in.
type authRequest struct {
	ClientID    string
	RedirectURI string
	State       string
	Nonce       string
	Created     time.Time
}

// issuedCode is a one-time authorization code bound to a completed login.
type issuedCode struct {
	User        User
	ClientID    string
	RedirectURI string
	Nonce       string
	Expires     time.Time
}

// IdP serves discovery, authorize, login, token and JWKS endpoints for one
// registered client. The issuer must be set to the public base URL the IdP
// is reached on before serving requests.
type IdP struct {
	ClientID     string
	ClientSecret string

	users map[string]User
	key   *rsa.PrivateKey

	mu      sync.Mutex
	issuer  string
	pending map[string]*authRequest
	codes   map[string]*issuedCode
}

// New creates an IdP for one client. With no users given, DefaultUsers are
// registered.
func New(clientID, clientSecret string, users ...User) (*IdP, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	if len(users) == 0 {
		users = DefaultUsers()
	}
	byName := make(map[string]User, len(users))
	for _, u := range users {
		byName[u.Username] = u
	}
	return &IdP{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		users:        byName,
		key:          key,
		pending:      make(map[string]*authRequest),
		codes:        make(map[string]*issuedCode),
	}, nil
}

// Users returns the registered demo accounts.
func (f *IdP) Users() []User {
	users := make([]User, 0, len(f.users))
	for _, u := range f.users {
		users = append(users, u)
	}
	return users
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
	mux.HandleFunc("/login", f.login)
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

// authorize parks the request and sends the user to the login page. As a
// dev tool the IdP keeps no redirect_uri allowlist; it only requires the uri
// to parse.
func (f *IdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != f.ClientID {
		http.Error(w, "unknown client", http.StatusBadRequest)
		return
	}
	if q.Get("response_type") != "code" {
		http.Error(w, "unsupported response_type", http.StatusBadRequest)
		return
	}
	if _, err := url.Parse(q.Get("redirect_uri")); err != nil || q.Get("redirect_uri") == "" {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}

	id := randomID()
	f.mu.Lock()
	for reqID, req := range f.pending {
		if time.Since(req.Created) > authRequestTTL {
			delete(f.pending, reqID)
		}
	}
	f.pending[id] = &authRequest{
		ClientID:    q.Get("client_id"),
		RedirectURI: q.Get("redirect_uri"),
		State:       q.Get("state"),
		Nonce:       q.Get("nonce"),
		Created:     time.Now(),
	}
	f.mu.Unlock()

	http.Redirect(w, r, "/login?req="+url.QueryEscape(id), http.StatusFound)
}

type loginPage struct {
	ReqID    string
	Username string
	Error    string
}

func (f *IdP) login(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if f.pendingByID(r.URL.Query().Get("req")) == nil {
			http.Error(w, "unknown or expired login request", http.StatusBadRequest)
			return
		}
		f.renderLogin(w, loginPage{ReqID: r.URL.Query().Get("req")})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	reqID := r.PostFormValue("req")
	req := f.pendingByID(reqID)
	if req == nil {
		http.Error(w, "unknown or expired login request", http.StatusBadRequest)
		return
	}

	username := r.PostFormValue("username")
	user, ok := f.users[username]
	if !ok || user.Password != r.PostFormValue("password") {
		// The pending request stays alive so the user can retry.
		f.renderLogin(w, loginPage{ReqID: reqID, Username: username, Error: "Invalid username or password."})
		return
	}

	code := randomID()
	f.mu.Lock()
	delete(f.pending, reqID)
	f.codes[code] = &issuedCode{
		User:        user,
		ClientID:    req.ClientID,
		RedirectURI: req.RedirectURI,
		Nonce:       req.Nonce,
		Expires:     time.Now().Add(codeTTL),
	}
	f.mu.Unlock()

	redirectURI, err := url.Parse(req.RedirectURI)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	params := redirectURI.Query()
	params.Set("code", code)
	params.Set("state", req.State)
	redirectURI.RawQuery = params.Encode()
	// 302, not 307: clients must turn the redirect after this POST into a GET.
	http.Redirect(w, r, redirectURI.String(), http.StatusFound)
}

func (f *IdP) pendingByID(id string) *authRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	req := f.pending[id]
	if req == nil || time.Since(req.Created) > authRequestTTL {
		return nil
	}
	return req
}

func (f *IdP) renderLogin(w http.ResponseWriter, page loginPage) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := loginTemplate.Execute(w, page); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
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

	codeValue := r.PostFormValue("code")
	f.mu.Lock()
	code := f.codes[codeValue]
	delete(f.codes, codeValue)
	f.mu.Unlock()
	valid := code != nil && time.Now().Before(code.Expires) &&
		r.PostFormValue("grant_type") == "authorization_code"
	// The relying party echoes the redirect_uri it used at /authorize.
	if valid && r.PostFormValue("redirect_uri") != "" && r.PostFormValue("redirect_uri") != code.RedirectURI {
		valid = false
	}
	if !valid {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
		return
	}

	writeJSON(w, map[string]any{
		"access_token": randomID(),
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     f.signIDToken(code.User, code.Nonce),
	})
}

func (f *IdP) signIDToken(user User, nonce string) string {
	now := time.Now()
	claims := map[string]any{
		"iss": f.Issuer(),
		"sub": user.Sub,
		"aud": []string{f.ClientID},
		"exp": now.Add(time.Hour).Unix(),
		// Backdated so the relying party's clock-skew check always passes.
		"iat":                now.Add(-10 * time.Second).Unix(),
		"email":              user.Email,
		"email_verified":     user.EmailVerified,
		"name":               user.Name,
		"given_name":         user.GivenName,
		"family_name":        user.FamilyName,
		"preferred_username": user.Username,
	}
	if nonce != "" {
		claims["nonce"] = nonce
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

func randomID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		panic(err)
	}
}
