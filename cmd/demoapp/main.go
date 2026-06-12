// Command demoapp runs the demo relying party of the STS: a home page with a
// sign-in button and a callback that exchanges the authorization code for
// tokens and shows them. Start order: cmd/idp, cmd/sts, then this (it
// discovers the STS endpoints at startup).
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/antoinekop/oidc-sts/internal/demoapp"
)

func main() {
	port := flag.Int("port", 9995, "listen port")
	stsIssuer := flag.String("sts-issuer", "http://localhost:9998", "issuer URL of the STS")
	clientID := flag.String("client-id", "web-app", "client id registered at the STS")
	clientSecret := flag.String("client-secret", "s3cret", "client secret registered at the STS")
	flag.Parse()

	app, err := demoapp.New(*stsIssuer, *clientID, *clientSecret)
	if err != nil {
		slog.Error("demoapp failed", "error", err)
		os.Exit(1)
	}
	app.SetBaseURL(fmt.Sprintf("http://localhost:%d", *port))

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", *port),
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	slog.Info("demo app listening", "url", fmt.Sprintf("http://localhost:%d", *port), "sts", *stsIssuer)
	if err := srv.ListenAndServe(); err != nil {
		slog.Error("demoapp failed", "error", err)
		os.Exit(1)
	}
}
