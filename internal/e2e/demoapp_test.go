package e2e

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/antoinekop/oidc-sts/internal/demoapp"
	"github.com/antoinekop/oidc-sts/internal/idp"
)

// TestDemoAppUIFlow drives the complete stack a user sees in the browser:
// demo app home -> sign in at the STS -> IdP login form -> back through the
// STS to the demo app callback, which exchanges the code and renders tokens.
func TestDemoAppUIFlow(t *testing.T) {
	provider := startUIIdP(t)

	// The demo app needs the STS running (discovery in New) and the STS needs
	// the app's redirect URI registered, so start a placeholder server first.
	var handler atomic.Pointer[http.Handler]
	demoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*handler.Load()).ServeHTTP(w, r)
	}))
	t.Cleanup(demoSrv.Close)

	f := &fixture{}
	wireSTS(t, f, provider.Issuer(), demoSrv.URL+"/callback")

	app, err := demoapp.New(f.stsURL, webClientID, webClientSecret)
	if err != nil {
		t.Fatalf("demoapp.New() error = %v", err)
	}
	app.SetBaseURL(demoSrv.URL)
	h := app.Handler()
	handler.Store(&h)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Jar: jar}

	// Home page offers the sign-in link.
	resp, err := browser.Get(demoSrv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	home, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(home), `href="/signin"`) {
		t.Fatalf("home page status %d, body:\n%s", resp.StatusCode, home)
	}

	// Sign in: redirect chain ends on the IdP login form.
	resp, err = browser.Get(demoSrv.URL + "/signin")
	if err != nil {
		t.Fatal(err)
	}
	form, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signin chain ended with status %d: %s", resp.StatusCode, form)
	}
	if got, want := resp.Request.URL.String(), provider.Issuer()+"/login"; !strings.HasPrefix(got, want) {
		t.Fatalf("signin ended at %q, want login page %q", got, want)
	}
	reqID := resp.Request.URL.Query().Get("req")
	if reqID == "" {
		t.Fatal("login page reached without a pending request id")
	}

	// Log in; the chain runs through the STS back to the demo app callback,
	// which exchanges the code and renders the tokens page.
	user := idp.DefaultUsers()[0]
	resp = postLogin(t, browser, provider, reqID, user.Username, user.Password)
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login chain ended with status %d: %s", resp.StatusCode, page)
	}
	if got, want := resp.Request.URL.String(), demoSrv.URL+"/callback"; !strings.HasPrefix(got, want) {
		t.Fatalf("login ended at %q, want demo app callback %q", got, want)
	}

	body := string(page)
	wantSub := provider.Issuer() + "#" + user.Sub
	for _, want := range []string{user.Name, user.Email, wantSub, "refresh_token", "Userinfo"} {
		if !strings.Contains(body, want) {
			t.Errorf("tokens page misses %q:\n%s", want, body)
		}
	}

	// Reusing the state must fail: it was consumed by the callback.
	resp, err = browser.Get(resp.Request.URL.String())
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Error("replayed callback with consumed state succeeded")
	}
}
