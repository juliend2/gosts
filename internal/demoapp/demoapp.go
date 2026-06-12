// Package demoapp is a minimal relying party for the STS: a home page with a
// sign-in button, and a callback that exchanges the authorization code for
// tokens and renders them. It exists so the brokered login flow can be
// exercised without writing a downstream app; never use it in production.
package demoapp

import (
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"crypto/rand"
	"encoding/hex"
)

const stateTTL = 10 * time.Minute

//go:embed templates/*.html
var templateFS embed.FS

var templates = template.Must(template.ParseFS(templateFS, "templates/*.html"))

// App is a confidential OAuth client of the STS. The base URL must be set to
// the public URL the app is reached on before serving requests.
type App struct {
	ClientID     string
	ClientSecret string

	authorizeEndpoint string
	tokenEndpoint     string
	userinfoEndpoint  string

	mu      sync.Mutex
	baseURL string
	// states holds outstanding sign-in attempts; consumed at the callback.
	states map[string]time.Time
}

// New discovers the STS endpoints; the STS must already be running.
func New(stsIssuer, clientID, clientSecret string) (*App, error) {
	resp, err := http.Get(strings.TrimRight(stsIssuer, "/") + "/.well-known/openid-configuration")
	if err != nil {
		return nil, fmt.Errorf("discover STS %s (is it running?): %w", stsIssuer, err)
	}
	defer resp.Body.Close()
	var disco struct {
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		UserinfoEndpoint      string `json:"userinfo_endpoint"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&disco); err != nil {
		return nil, fmt.Errorf("decode STS discovery document: %w", err)
	}
	if disco.AuthorizationEndpoint == "" || disco.TokenEndpoint == "" {
		return nil, fmt.Errorf("STS discovery document misses endpoints: %+v", disco)
	}
	return &App{
		ClientID:          clientID,
		ClientSecret:      clientSecret,
		authorizeEndpoint: disco.AuthorizationEndpoint,
		tokenEndpoint:     disco.TokenEndpoint,
		userinfoEndpoint:  disco.UserinfoEndpoint,
		states:            make(map[string]time.Time),
	}, nil
}

// SetBaseURL sets the public base URL; needed separately from New because
// httptest servers only know their URL after starting.
func (a *App) SetBaseURL(baseURL string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.baseURL = strings.TrimRight(baseURL, "/")
}

func (a *App) redirectURI() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.baseURL + "/callback"
}

func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", a.home)
	mux.HandleFunc("/signin", a.signin)
	mux.HandleFunc("/callback", a.callback)
	return mux
}

func (a *App) home(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := templates.ExecuteTemplate(w, "home.html", nil); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// signin starts the authorization code flow at the STS.
func (a *App) signin(w http.ResponseWriter, r *http.Request) {
	state := randomID()
	a.mu.Lock()
	for s, created := range a.states {
		if time.Since(created) > stateTTL {
			delete(a.states, s)
		}
	}
	a.states[state] = time.Now()
	a.mu.Unlock()

	http.Redirect(w, r, a.authorizeEndpoint+"?"+url.Values{
		"client_id":     {a.ClientID},
		"redirect_uri":  {a.redirectURI()},
		"response_type": {"code"},
		"scope":         {"openid profile email offline_access"},
		"state":         {state},
	}.Encode(), http.StatusFound)
}

type claimRow struct{ Key, Value string }

type tokensPage struct {
	Name   string
	Email  string
	Sub    string
	Claims []claimRow

	TokenType    string
	ExpiresIn    int
	Scope        string
	AccessToken  string
	RefreshToken string
	IDToken      string
	Userinfo     string
}

// callback consumes the state, exchanges the code at the STS token endpoint
// and renders the resulting tokens.
func (a *App) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		http.Error(w, fmt.Sprintf("authorization failed: %s: %s", e, q.Get("error_description")), http.StatusBadRequest)
		return
	}
	state := q.Get("state")
	a.mu.Lock()
	created, known := a.states[state]
	delete(a.states, state)
	a.mu.Unlock()
	if !known || time.Since(created) > stateTTL {
		http.Error(w, "unknown or expired state; start again from the home page", http.StatusBadRequest)
		return
	}

	tokens, err := a.exchangeCode(q.Get("code"))
	if err != nil {
		http.Error(w, fmt.Sprintf("code exchange failed: %v", err), http.StatusBadGateway)
		return
	}

	claims, err := decodeJWTPayload(tokens.IDToken)
	if err != nil {
		http.Error(w, fmt.Sprintf("decode id_token: %v", err), http.StatusBadGateway)
		return
	}

	page := tokensPage{
		Name:         claimString(claims, "name"),
		Email:        claimString(claims, "email"),
		Sub:          claimString(claims, "sub"),
		Claims:       claimRows(claims),
		TokenType:    tokens.TokenType,
		ExpiresIn:    tokens.ExpiresIn,
		Scope:        tokens.Scope,
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		IDToken:      tokens.IDToken,
		Userinfo:     a.fetchUserinfo(tokens.AccessToken),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := templates.ExecuteTemplate(w, "tokens.html", page); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	IDToken          string `json:"id_token"`
	RefreshToken     string `json:"refresh_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int    `json:"expires_in"`
	Scope            string `json:"scope"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func (a *App) exchangeCode(code string) (*tokenResponse, error) {
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {a.redirectURI()},
	}
	req, err := http.NewRequest(http.MethodPost, a.tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(url.QueryEscape(a.ClientID), url.QueryEscape(a.ClientSecret))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	tokens := new(tokenResponse)
	if err := json.NewDecoder(resp.Body).Decode(tokens); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint returned %d: %s: %s", resp.StatusCode, tokens.Error, tokens.ErrorDescription)
	}
	return tokens, nil
}

// fetchUserinfo shows the access token in action; failures are rendered
// instead of aborting the page.
func (a *App) fetchUserinfo(accessToken string) string {
	if a.userinfoEndpoint == "" {
		return ""
	}
	req, err := http.NewRequest(http.MethodGet, a.userinfoEndpoint, nil)
	if err != nil {
		return err.Error()
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var pretty map[string]any
	if err := json.Unmarshal(body, &pretty); err != nil {
		return string(body)
	}
	out, err := json.MarshalIndent(pretty, "", "  ")
	if err != nil {
		return string(body)
	}
	return string(out)
}

func decodeJWTPayload(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("not a JWT (%d segments)", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	claims := make(map[string]any)
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func claimString(claims map[string]any, key string) string {
	if s, ok := claims[key].(string); ok {
		return s
	}
	return ""
}

func claimRows(claims map[string]any) []claimRow {
	keys := make([]string, 0, len(claims))
	for k := range claims {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	rows := make([]claimRow, 0, len(keys))
	for _, k := range keys {
		v := claims[k]
		value, ok := v.(string)
		if !ok {
			b, err := json.Marshal(v)
			if err != nil {
				b = []byte(fmt.Sprint(v))
			}
			value = string(b)
		}
		rows = append(rows, claimRow{Key: k, Value: value})
	}
	return rows
}

func randomID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
