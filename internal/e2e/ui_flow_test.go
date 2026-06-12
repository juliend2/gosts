package e2e

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/antoinekop/oidc-sts/internal/idp"
)

// startUIIdP starts the interactive dev IdP (the one with the HTML login
// page) on an httptest server.
func startUIIdP(t *testing.T) *idp.IdP {
	t.Helper()
	provider, err := idp.New(brokerClientID, brokerSecret)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(provider.Handler())
	t.Cleanup(srv.Close)
	provider.SetIssuer(srv.URL)
	return provider
}

// newUIFixture wires the STS against the interactive dev IdP instead of the
// auto-approving fakeidp.
func newUIFixture(t *testing.T) (*fixture, *idp.IdP) {
	t.Helper()
	provider := startUIIdP(t)
	f := &fixture{}
	wireSTS(t, f, provider.Issuer())
	return f, provider
}

// startUIFlow follows the redirect chain STS /authorize -> IdP /authorize ->
// IdP /login and returns the browser client, the pending login request id
// and the login form body.
func startUIFlow(t *testing.T, f *fixture, provider *idp.IdP, state string) (*http.Client, string, string) {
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
		"scope":         {"openid profile email"},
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
	if got, want := resp.Request.URL.String(), provider.Issuer()+"/login"; !strings.HasPrefix(got, want) {
		t.Fatalf("flow ended at %q, want login page %q", got, want)
	}
	reqID := resp.Request.URL.Query().Get("req")
	if reqID == "" {
		t.Fatal("login page reached without a pending request id")
	}
	return browser, reqID, string(body)
}

func postLogin(t *testing.T, browser *http.Client, provider *idp.IdP, reqID, username, password string) *http.Response {
	t.Helper()
	resp, err := browser.PostForm(provider.Issuer()+"/login", url.Values{
		"req":      {reqID},
		"username": {username},
		"password": {password},
	})
	if err != nil {
		t.Fatalf("login post failed: %v", err)
	}
	return resp
}

func TestUILoginCodeFlow(t *testing.T) {
	f, provider := newUIFixture(t)
	browser, reqID, form := startUIFlow(t, f, provider, "ui-state")
	if !strings.Contains(form, `name="req"`) || !strings.Contains(form, `type="password"`) {
		t.Fatalf("login page is not a credentials form:\n%s", form)
	}

	user := idp.DefaultUsers()[0]
	resp := postLogin(t, browser, provider, reqID, user.Username, user.Password)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "app callback reached") {
		t.Fatalf("login did not end at the app callback: status %d, body %s", resp.StatusCode, body)
	}

	cb := f.lastCallback.Load()
	if cb == nil {
		t.Fatal("app callback was never reached")
	}
	if got := cb.Get("state"); got != "ui-state" {
		t.Fatalf("state = %q, want %q", got, "ui-state")
	}
	code := cb.Get("code")
	if code == "" {
		t.Fatalf("no authorization code delivered, callback params: %v", *cb)
	}

	tokens, status := f.postToken(t, webClientID, webClientSecret, url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {f.appURL + "/callback"},
	})
	if status != http.StatusOK {
		t.Fatalf("token exchange status = %d, error = %q", status, tokens.Error)
	}

	wantSub := provider.Issuer() + "#" + user.Sub
	access := f.verifyJWT(t, tokens.AccessToken)
	if access["iss"] != f.stsURL || access["sub"] != wantSub {
		t.Errorf("access token iss=%v sub=%v, want iss=%q sub=%q", access["iss"], access["sub"], f.stsURL, wantSub)
	}

	idToken := f.verifyJWT(t, tokens.IDToken)
	if idToken["sub"] != wantSub {
		t.Errorf("id token sub = %v, want %q", idToken["sub"], wantSub)
	}
	if idToken["email"] != user.Email {
		t.Errorf("id token email = %v, want %q", idToken["email"], user.Email)
	}
	if idToken["name"] != user.Name {
		t.Errorf("id token name = %v, want %q", idToken["name"], user.Name)
	}
	if idToken["preferred_username"] != user.Username {
		t.Errorf("id token preferred_username = %v, want %q", idToken["preferred_username"], user.Username)
	}
}

func TestUILoginWrongPassword(t *testing.T) {
	f, provider := newUIFixture(t)
	browser, reqID, _ := startUIFlow(t, f, provider, "ui-state-bad")

	user := idp.DefaultUsers()[0]
	resp := postLogin(t, browser, provider, reqID, user.Username, "wrong-password")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("failed login status = %d, want 200 with re-rendered form", resp.StatusCode)
	}
	if got := resp.Request.URL.String(); got != provider.Issuer()+"/login" {
		t.Fatalf("failed login ended at %q, want the login page", got)
	}
	if !strings.Contains(string(body), "Invalid username or password") || !strings.Contains(string(body), "<form") {
		t.Fatalf("failed login did not re-render the form with an error:\n%s", body)
	}
	if f.lastCallback.Load() != nil {
		t.Fatal("app callback reached despite failed login")
	}

	// The pending request must survive the failed attempt so retry works.
	resp = postLogin(t, browser, provider, reqID, user.Username, user.Password)
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "app callback reached") {
		t.Fatalf("retry after failed login did not complete: status %d, body %s", resp.StatusCode, body)
	}
	if f.lastCallback.Load() == nil {
		t.Fatal("app callback not reached after retry")
	}
}
