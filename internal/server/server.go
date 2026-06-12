// Package server assembles the STS: the OpenID Provider (zitadel/oidc op),
// the in-memory storage and the upstream login broker, mounted on one handler.
package server

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/antoinekop/oidc-sts/internal/config"
	"github.com/antoinekop/oidc-sts/internal/storage"
	"github.com/antoinekop/oidc-sts/internal/upstream"
)

// New builds the complete STS http.Handler from a validated config.
// rpOptions are passed to the upstream relying party (used by tests to
// inject an HTTP client).
func New(ctx context.Context, cfg *config.Config, rpOptions ...rp.Option) (http.Handler, error) {
	signingKey, err := storage.LoadOrGenerateKey(cfg.SigningKeyFile)
	if err != nil {
		return nil, err
	}
	store := storage.New(cfg.Clients, signingKey)

	opConfig := &op.Config{
		CryptoKey:             randomKey(),
		CodeMethodS256:        true,
		AuthMethodPost:        true,
		GrantTypeRefreshToken: true,
		SupportedScopes:       supportedScopes(cfg),
		SupportedClaims: []string{
			"sub", "aud", "exp", "iat", "iss", "auth_time", "nonce", "amr",
			"name", "given_name", "family_name", "preferred_username",
			"email", "email_verified",
		},
	}

	var opOptions []op.Option
	if strings.HasPrefix(cfg.Issuer, "http://") {
		opOptions = append(opOptions, op.WithAllowInsecure())
	}
	provider, err := op.NewProvider(opConfig, store, op.StaticIssuer(cfg.Issuer), opOptions...)
	if err != nil {
		return nil, fmt.Errorf("create OpenID provider: %w", err)
	}

	redirectURI := strings.TrimSuffix(cfg.Issuer, "/") + upstream.CallbackPath
	broker, err := upstream.New(ctx, cfg.Upstream, redirectURI, store, op.AuthCallbackURL(provider), rpOptions...)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle(storage.LoginPath, broker.LoginHandler())
	mux.Handle(upstream.CallbackPath, broker.CallbackHandler())
	mux.Handle("/", provider)
	return mux, nil
}

// supportedScopes advertises the standard scopes plus every custom scope
// any configured client may request.
func supportedScopes(cfg *config.Config) []string {
	scopes := []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopeOfflineAccess}
	seen := make(map[string]bool, len(scopes))
	for _, s := range scopes {
		seen[s] = true
	}
	for _, client := range cfg.Clients {
		for _, s := range client.Scopes {
			if !seen[s] {
				seen[s] = true
				scopes = append(scopes, s)
			}
		}
	}
	return scopes
}

// randomKey returns the AES key used to encrypt opaque artifacts (auth
// codes). State is in-memory only, so a fresh key per start is fine.
func randomKey() [32]byte {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		panic(err)
	}
	return key
}
