package e2e

import (
	"net/http/httptest"
	"testing"

	"github.com/antoinekop/oidc-sts/internal/fakeidp"
)

// newFakeIdP starts the shared fake upstream IdP on an httptest server.
func newFakeIdP(t *testing.T, clientID, secret string) *fakeidp.IdP {
	t.Helper()
	idp, err := fakeidp.New(clientID, secret)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(idp.Handler())
	t.Cleanup(srv.Close)
	idp.SetIssuer(srv.URL)
	return idp
}
