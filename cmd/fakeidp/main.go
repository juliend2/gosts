// Command fakeidp runs the in-process fake OIDC identity provider for local
// development of the STS. It auto-approves every login as a static test
// user — never expose it outside localhost.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/antoinekop/oidc-sts/internal/fakeidp"
)

func main() {
	port := flag.Int("port", 9997, "listen port")
	clientID := flag.String("client-id", "sts-broker", "the client id the STS uses")
	clientSecret := flag.String("client-secret", "brokersecret", "the client secret the STS uses")
	flag.Parse()

	idp, err := fakeidp.New(*clientID, *clientSecret)
	if err != nil {
		slog.Error("fakeidp failed", "error", err)
		os.Exit(1)
	}
	idp.SetIssuer(fmt.Sprintf("http://localhost:%d", *port))

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", *port),
		Handler:           idp.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	slog.Info("fake idp listening", "issuer", idp.Issuer(), "user", idp.UserSub)
	if err := srv.ListenAndServe(); err != nil {
		slog.Error("fakeidp failed", "error", err)
		os.Exit(1)
	}
}
