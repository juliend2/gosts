package storage

import (
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/antoinekop/oidc-sts/internal/config"
)

// LoginPath is where the OP redirects the user agent to start a login;
// the STS forwards from there to the upstream identity provider.
const LoginPath = "/login"

// Client adapts a config.Client to the op.Client interface.
// All configured clients are confidential web clients issuing JWT access tokens.
type Client struct {
	cfg config.Client
}

var _ op.Client = &Client{}

func (c *Client) GetID() string                         { return c.cfg.ID }
func (c *Client) RedirectURIs() []string                { return c.cfg.RedirectURIs }
func (c *Client) PostLogoutRedirectURIs() []string      { return nil }
func (c *Client) ApplicationType() op.ApplicationType   { return op.ApplicationTypeWeb }
func (c *Client) AuthMethod() oidc.AuthMethod           { return oidc.AuthMethodBasic }
func (c *Client) AccessTokenType() op.AccessTokenType   { return op.AccessTokenTypeJWT }
func (c *Client) IDTokenLifetime() time.Duration        { return time.Hour }
func (c *Client) DevMode() bool                         { return c.cfg.DevMode }
func (c *Client) IDTokenUserinfoClaimsAssertion() bool  { return true }
func (c *Client) ClockSkew() time.Duration              { return 0 }

func (c *Client) ResponseTypes() []oidc.ResponseType {
	if c.cfg.HasGrant(config.GrantAuthorizationCode) {
		return []oidc.ResponseType{oidc.ResponseTypeCode}
	}
	return nil
}

func (c *Client) GrantTypes() []oidc.GrantType {
	grants := make([]oidc.GrantType, 0, len(c.cfg.GrantTypes))
	for _, g := range c.cfg.GrantTypes {
		switch g {
		case config.GrantAuthorizationCode:
			grants = append(grants, oidc.GrantTypeCode)
		case config.GrantRefreshToken:
			grants = append(grants, oidc.GrantTypeRefreshToken)
		case config.GrantClientCredentials:
			grants = append(grants, oidc.GrantTypeClientCredentials)
		}
	}
	return grants
}

func (c *Client) LoginURL(authRequestID string) string {
	return LoginPath + "?authRequestID=" + authRequestID
}

func (c *Client) RestrictAdditionalIdTokenScopes() func(scopes []string) []string {
	return func(scopes []string) []string { return scopes }
}

func (c *Client) RestrictAdditionalAccessTokenScopes() func(scopes []string) []string {
	return func(scopes []string) []string { return scopes }
}

func (c *Client) IsScopeAllowed(scope string) bool {
	for _, s := range c.cfg.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// allowedScopes filters the requested scopes down to those the client may use.
func (c *Client) allowedScopes(requested []string) []string {
	allowed := make([]string, 0, len(requested))
	for _, s := range requested {
		if c.IsScopeAllowed(s) {
			allowed = append(allowed, s)
		}
	}
	return allowed
}

// audience returns the token audience for this client: the configured
// audiences plus the client id itself.
func (c *Client) audience() []string {
	aud := make([]string, 0, len(c.cfg.Audience)+1)
	aud = append(aud, c.cfg.Audience...)
	return append(aud, c.cfg.ID)
}
