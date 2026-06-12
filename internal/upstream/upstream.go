// Package upstream brokers logins to the external OIDC identity provider:
// the STS acts as a relying party toward the configured upstream issuer and
// maps the verified id_token claims to a local user session.
package upstream

import (
	"context"
	"fmt"
	"net/http"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/antoinekop/oidc-sts/internal/config"
	"github.com/antoinekop/oidc-sts/internal/storage"
)

// CallbackPath is where the upstream IdP redirects back to after login.
const CallbackPath = "/login/callback"

// Broker connects the OP side of the STS with the upstream identity provider.
type Broker struct {
	party rp.RelyingParty
	store *storage.Storage
	// callbackURL builds the OP callback URL that resumes the original
	// authorization request once the upstream login succeeded.
	callbackURL func(ctx context.Context, authRequestID string) string
}

// New discovers the upstream issuer and prepares the relying party.
// redirectURI must be the absolute URL of CallbackPath on this STS.
func New(ctx context.Context, cfg config.Upstream, redirectURI string, store *storage.Storage, callbackURL func(context.Context, string) string, options ...rp.Option) (*Broker, error) {
	party, err := rp.NewRelyingPartyOIDC(ctx, cfg.Issuer, cfg.ClientID, cfg.ClientSecret, redirectURI, cfg.Scopes, options...)
	if err != nil {
		return nil, fmt.Errorf("discover upstream identity provider %s: %w", cfg.Issuer, err)
	}
	return &Broker{party: party, store: store, callbackURL: callbackURL}, nil
}

// LoginHandler handles the OP login redirect: it forwards the user agent to
// the upstream IdP, carrying the STS auth request id as OAuth state.
func (b *Broker) LoginHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authRequestID := r.URL.Query().Get("authRequestID")
		if authRequestID == "" {
			http.Error(w, "authRequestID missing", http.StatusBadRequest)
			return
		}
		if _, err := b.store.AuthRequestByID(r.Context(), authRequestID); err != nil {
			http.Error(w, "unknown or expired auth request", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, rp.AuthURL(authRequestID, b.party), http.StatusFound)
	}
}

// CallbackHandler exchanges the upstream code, verifies the id_token, maps
// the claims to a user session and resumes the original authorization request.
func (b *Broker) CallbackHandler() http.HandlerFunc {
	return rp.CodeExchangeHandler(rp.CodeExchangeCallback[*oidc.IDTokenClaims](b.onCodeExchange), b.party)
}

func (b *Broker) onCodeExchange(w http.ResponseWriter, r *http.Request, tokens *oidc.Tokens[*oidc.IDTokenClaims], state string, party rp.RelyingParty) {
	user := MapUser(tokens.IDTokenClaims)
	b.store.UpsertUser(user)
	if err := b.store.CompleteAuthRequest(state, user.ID); err != nil {
		http.Error(w, "unknown or expired auth request", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, b.callbackURL(r.Context(), state), http.StatusFound)
}

// MapUser converts verified upstream id_token claims into a local user
// session. The subject is namespaced with the upstream issuer host so
// subjects from different issuers can never collide.
func MapUser(claims *oidc.IDTokenClaims) *storage.User {
	return &storage.User{
		ID:                claims.Issuer + "#" + claims.Subject,
		Email:             claims.Email,
		EmailVerified:     bool(claims.EmailVerified),
		Name:              claims.Name,
		GivenName:         claims.GivenName,
		FamilyName:        claims.FamilyName,
		PreferredUsername: claims.PreferredUsername,
	}
}
