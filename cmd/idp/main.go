// Command idp runs the interactive dev OIDC identity provider with an HTML
// login page, for local development of the STS. Credentials are plaintext
// demo accounts — never expose it outside localhost. Use cmd/demoapp as the
// downstream relying party to exercise the full brokered flow.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/antoinekop/oidc-sts/internal/idp"
)

func main() {
	port := flag.Int("port", 9996, "listen port")
	clientID := flag.String("client-id", "sts-broker", "the client id the STS uses")
	clientSecret := flag.String("client-secret", "brokersecret", "the client secret the STS uses")
	flag.Parse()

	provider, err := idp.New(*clientID, *clientSecret)
	if err != nil {
		slog.Error("idp failed", "error", err)
		os.Exit(1)
	}
	provider.SetIssuer(fmt.Sprintf("http://localhost:%d", *port))

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", *port),
		Handler:           provider.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	slog.Info("dev idp listening", "issuer", provider.Issuer())
	for _, u := range provider.Users() {
		slog.Info("demo user", "username", u.Username, "password", u.Password, "email", u.Email)
	}
	if err := srv.ListenAndServe(); err != nil {
		slog.Error("idp failed", "error", err)
		os.Exit(1)
	}
}
