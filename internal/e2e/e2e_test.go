// Package e2e runs the complete STS in-process and drives both supported
// flows over real HTTP: the brokered authorization code flow (against a fake
// upstream IdP) and the client_credentials grant. No network or Docker needed.
package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/antoinekop/oidc-sts/internal/config"
	"github.com/antoinekop/oidc-sts/internal/fakeidp"
	"github.com/antoinekop/oidc-sts/internal/server"
)

const (
	webClientID     = "web-app"
	webClientSecret = "websecret"
	m2mClientID     = "batch-job"
	m2mClientSecret = "batchsecret"
	brokerClientID  = "sts-broker"
	brokerSecret    = "brokersecret"
)

// fixture is a fully wired STS with a fake upstream IdP and an "app" server
// standing in for the downstream relying party's redirect target.
type fixture struct {
	stsURL string
	idp    *fakeidp.IdP

	appURL string
	// lastCallback holds the query params the app callback last received.
	lastCallback atomic.Pointer[url.Values]
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{}
	f.idp = newFakeIdP(t, brokerClientID, brokerSecret)
	wireSTS(t, f, f.idp.Issuer())
	return f
}

// wireSTS starts the app-callback server and the STS pointed at the given
// upstream issuer, filling in f.stsURL and f.appURL. Extra redirect URIs are
// registered for the web client alongside the app-callback server's.
func wireSTS(t *testing.T, f *fixture, upstreamIssuer string, extraRedirectURIs ...string) {
	t.Helper()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f.lastCallback.Store(&q)
		fmt.Fprint(w, "app callback reached")
	}))
	t.Cleanup(app.Close)
	f.appURL = app.URL

	// The STS issuer must equal its server URL, which is only known after the
	// listener exists; swap the real handler in after construction.
	var handler atomic.Pointer[http.Handler]
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*handler.Load()).ServeHTTP(w, r)
	}))
	t.Cleanup(sts.Close)
	f.stsURL = sts.URL

	cfg := &config.Config{
		Issuer:         sts.URL,
		SigningKeyFile: filepath.Join(t.TempDir(), "sts_rsa.pem"),
		Upstream: config.Upstream{
			Issuer:       upstreamIssuer,
			ClientID:     brokerClientID,
			ClientSecret: brokerSecret,
			Scopes:       []string{"openid", "profile", "email"},
		},
		Clients: []config.Client{
			{
				ID:           webClientID,
				Secret:       webClientSecret,
				RedirectURIs: append([]string{app.URL + "/callback"}, extraRedirectURIs...),
				GrantTypes:   []string{config.GrantAuthorizationCode, config.GrantRefreshToken},
				Scopes:       []string{"openid", "profile", "email", "offline_access"},
				Audience:     []string{"api://my-api"},
				DevMode:      true,
			},
			{
				ID:         m2mClientID,
				Secret:     m2mClientSecret,
				GrantTypes: []string{config.GrantClientCredentials},
				Scopes:     []string{"api.read", "api.write"},
				Audience:   []string{"api://my-api"},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("test config invalid: %v", err)
	}
	h, err := server.New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("server.New() error = %v", err)
	}
	handler.Store(&h)
}

// runCodeFlow drives the browser part of the authorization code flow through
// all redirects (STS -> fake IdP -> STS -> app) and returns the code.
func (f *fixture) runCodeFlow(t *testing.T, scopes, state string) string {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Jar: jar}

	authorizeURL := f.stsURL + "/authorize?" + url.Values{
		"client_id":     {webClientID},
		"redirect_uri":  {f.appURL + "/callback"},
		"response_type": {"code"},
		"scope":         {scopes},
		"state":         {state},
	}.Encode()
	resp, err := browser.Get(authorizeURL)
	if err != nil {
		t.Fatalf("authorize request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("flow ended with status %d: %s", resp.StatusCode, body)
	}

	cb := f.lastCallback.Load()
	if cb == nil {
		t.Fatal("app callback was never reached")
	}
	if got := cb.Get("state"); got != state {
		t.Fatalf("state = %q, want %q", got, state)
	}
	code := cb.Get("code")
	if code == "" {
		t.Fatalf("no authorization code delivered, callback params: %v", *cb)
	}
	return code
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
}

func (f *fixture) postToken(t *testing.T, clientID, secret string, form url.Values) (*tokenResponse, int) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.stsURL+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	defer resp.Body.Close()
	tr := new(tokenResponse)
	if err := json.NewDecoder(resp.Body).Decode(tr); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	return tr, resp.StatusCode
}

// verifyJWT checks the signature against the STS JWKS and returns the claims.
func (f *fixture) verifyJWT(t *testing.T, token string) map[string]any {
	t.Helper()
	resp, err := http.Get(f.stsURL + "/keys")
	if err != nil {
		t.Fatalf("fetch JWKS: %v", err)
	}
	defer resp.Body.Close()
	var jwks jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		t.Fatalf("decode JWKS: %v", err)
	}

	jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("parse JWT: %v", err)
	}
	keys := jwks.Key(jws.Signatures[0].Header.KeyID)
	if len(keys) == 0 {
		t.Fatalf("kid %q not in JWKS", jws.Signatures[0].Header.KeyID)
	}
	payload, err := jws.Verify(keys[0])
	if err != nil {
		t.Fatalf("JWT signature invalid: %v", err)
	}
	claims := make(map[string]any)
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func audienceContains(claims map[string]any, want string) bool {
	switch aud := claims["aud"].(type) {
	case string:
		return aud == want
	case []any:
		for _, a := range aud {
			if a == want {
				return true
			}
		}
	}
	return false
}

func TestDiscoveryAndJWKS(t *testing.T) {
	f := newFixture(t)

	resp, err := http.Get(f.stsURL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var disco struct {
		Issuer                           string   `json:"issuer"`
		AuthorizationEndpoint            string   `json:"authorization_endpoint"`
		TokenEndpoint                    string   `json:"token_endpoint"`
		JwksURI                          string   `json:"jwks_uri"`
		GrantTypesSupported              []string `json:"grant_types_supported"`
		IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
		ScopesSupported                  []string `json:"scopes_supported"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&disco); err != nil {
		t.Fatal(err)
	}
	if disco.Issuer != f.stsURL {
		t.Errorf("issuer = %q, want %q", disco.Issuer, f.stsURL)
	}
	if disco.TokenEndpoint != f.stsURL+"/oauth/token" {
		t.Errorf("token_endpoint = %q", disco.TokenEndpoint)
	}
	if len(disco.IDTokenSigningAlgValuesSupported) == 0 || disco.IDTokenSigningAlgValuesSupported[0] != "RS256" {
		t.Errorf("id_token algs = %v, want [RS256]", disco.IDTokenSigningAlgValuesSupported)
	}
	found := false
	for _, g := range disco.GrantTypesSupported {
		if g == "client_credentials" {
			found = true
		}
	}
	if !found {
		t.Errorf("client_credentials missing from grant_types_supported: %v", disco.GrantTypesSupported)
	}

	keysResp, err := http.Get(disco.JwksURI)
	if err != nil {
		t.Fatal(err)
	}
	defer keysResp.Body.Close()
	var jwks jose.JSONWebKeySet
	if err := json.NewDecoder(keysResp.Body).Decode(&jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0].Algorithm != "RS256" || jwks.Keys[0].Use != "sig" {
		t.Errorf("unexpected JWKS: %+v", jwks.Keys)
	}
}

func TestAuthorizationCodeFlow(t *testing.T) {
	f := newFixture(t)
	code := f.runCodeFlow(t, "openid profile email", "state-xyz")

	tokens, status := f.postToken(t, webClientID, webClientSecret, url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {f.appURL + "/callback"},
	})
	if status != http.StatusOK {
		t.Fatalf("token exchange status = %d, error = %q", status, tokens.Error)
	}
	if tokens.TokenType != "Bearer" || tokens.AccessToken == "" || tokens.IDToken == "" {
		t.Fatalf("incomplete token response: %+v", tokens)
	}

	wantSub := f.idp.Issuer() + "#" + f.idp.UserSub
	access := f.verifyJWT(t, tokens.AccessToken)
	if access["iss"] != f.stsURL {
		t.Errorf("access token iss = %v, want %q", access["iss"], f.stsURL)
	}
	if access["sub"] != wantSub {
		t.Errorf("access token sub = %v, want %q", access["sub"], wantSub)
	}
	if !audienceContains(access, "api://my-api") || !audienceContains(access, webClientID) {
		t.Errorf("access token aud = %v", access["aud"])
	}
	if access["client_id"] != webClientID {
		t.Errorf("access token client_id = %v", access["client_id"])
	}

	idToken := f.verifyJWT(t, tokens.IDToken)
	if idToken["iss"] != f.stsURL || idToken["sub"] != wantSub {
		t.Errorf("id token iss=%v sub=%v", idToken["iss"], idToken["sub"])
	}
	if !audienceContains(idToken, webClientID) {
		t.Errorf("id token aud = %v", idToken["aud"])
	}
	if idToken["email"] != f.idp.UserEmail {
		t.Errorf("id token email = %v, want claims mapped from upstream", idToken["email"])
	}
	if idToken["name"] != f.idp.UserName {
		t.Errorf("id token name = %v", idToken["name"])
	}

	// The access token works against the userinfo endpoint.
	req, _ := http.NewRequest(http.MethodGet, f.stsURL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	uiResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK {
		t.Fatalf("userinfo status = %d", uiResp.StatusCode)
	}
	var userinfo map[string]any
	if err := json.NewDecoder(uiResp.Body).Decode(&userinfo); err != nil {
		t.Fatal(err)
	}
	if userinfo["email"] != f.idp.UserEmail || userinfo["sub"] != wantSub {
		t.Errorf("userinfo = %v", userinfo)
	}

	// Auth code replay must fail.
	_, replayStatus := f.postToken(t, webClientID, webClientSecret, url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {f.appURL + "/callback"},
	})
	if replayStatus == http.StatusOK {
		t.Error("authorization code replay succeeded")
	}
}

func TestRefreshTokenFlow(t *testing.T) {
	f := newFixture(t)
	code := f.runCodeFlow(t, "openid email offline_access", "state-refresh")

	tokens, status := f.postToken(t, webClientID, webClientSecret, url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {f.appURL + "/callback"},
	})
	if status != http.StatusOK {
		t.Fatalf("token exchange status = %d, error = %q", status, tokens.Error)
	}
	if tokens.RefreshToken == "" {
		t.Fatal("offline_access requested but no refresh token issued")
	}

	refreshed, status := f.postToken(t, webClientID, webClientSecret, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokens.RefreshToken},
	})
	if status != http.StatusOK {
		t.Fatalf("refresh status = %d, error = %q", status, refreshed.Error)
	}
	if refreshed.AccessToken == "" || refreshed.RefreshToken == tokens.RefreshToken {
		t.Errorf("refresh token was not rotated")
	}

	// The previous refresh token must be dead after rotation.
	_, status = f.postToken(t, webClientID, webClientSecret, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokens.RefreshToken},
	})
	if status == http.StatusOK {
		t.Error("rotated-out refresh token still accepted")
	}
}

func TestClientCredentialsFlow(t *testing.T) {
	f := newFixture(t)

	tokens, status := f.postToken(t, m2mClientID, m2mClientSecret, url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"api.read"},
	})
	if status != http.StatusOK {
		t.Fatalf("client_credentials status = %d, error = %q", status, tokens.Error)
	}
	if tokens.AccessToken == "" || tokens.TokenType != "Bearer" {
		t.Fatalf("incomplete token response: %+v", tokens)
	}
	if !strings.Contains(tokens.Scope, "api.read") {
		t.Errorf("granted scope = %q, want api.read", tokens.Scope)
	}

	claims := f.verifyJWT(t, tokens.AccessToken)
	if claims["iss"] != f.stsURL {
		t.Errorf("iss = %v", claims["iss"])
	}
	if claims["sub"] != m2mClientID {
		t.Errorf("sub = %v, want %q", claims["sub"], m2mClientID)
	}
	if !audienceContains(claims, "api://my-api") || !audienceContains(claims, m2mClientID) {
		t.Errorf("aud = %v", claims["aud"])
	}
	exp, ok := claims["exp"].(float64)
	if !ok || time.Until(time.Unix(int64(exp), 0)) > config.DefaultAccessTokenLifetime+time.Minute {
		t.Errorf("exp = %v, want within default lifetime", claims["exp"])
	}
}

func TestNegativePaths(t *testing.T) {
	f := newFixture(t)

	t.Run("wrong client secret", func(t *testing.T) {
		tokens, status := f.postToken(t, m2mClientID, "wrong", url.Values{
			"grant_type": {"client_credentials"},
		})
		if status == http.StatusOK {
			t.Errorf("wrong secret accepted: %+v", tokens)
		}
	})

	t.Run("client credentials grant not allowed for code flow client", func(t *testing.T) {
		tokens, status := f.postToken(t, webClientID, webClientSecret, url.Values{
			"grant_type": {"client_credentials"},
		})
		if status == http.StatusOK {
			t.Errorf("code-flow-only client got client_credentials token: %+v", tokens)
		}
	})

	t.Run("disallowed scope rejected", func(t *testing.T) {
		tokens, status := f.postToken(t, m2mClientID, m2mClientSecret, url.Values{
			"grant_type": {"client_credentials"},
			"scope":      {"admin.everything"},
		})
		if status == http.StatusOK {
			t.Errorf("disallowed scope granted: %+v", tokens)
		}
	})

	t.Run("unregistered redirect uri", func(t *testing.T) {
		noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
		authorizeURL := f.stsURL + "/authorize?" + url.Values{
			"client_id":     {webClientID},
			"redirect_uri":  {"http://evil.example.com/steal"},
			"response_type": {"code"},
			"scope":         {"openid"},
		}.Encode()
		resp, err := noRedirect.Get(authorizeURL)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusOK {
			loc := resp.Header.Get("Location")
			if strings.Contains(loc, "evil.example.com") && strings.Contains(loc, "code=") {
				t.Error("code issued to unregistered redirect uri")
			}
			if resp.StatusCode == http.StatusFound && strings.HasPrefix(loc, "http://evil.example.com") {
				t.Errorf("redirected to unregistered uri: %s", loc)
			}
		}
	})

	t.Run("garbage bearer token rejected by userinfo", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, f.stsURL+"/userinfo", nil)
		req.Header.Set("Authorization", "Bearer not-a-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("userinfo accepted a garbage token")
		}
	})
}
