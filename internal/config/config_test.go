package config

import (
	"strings"
	"testing"
	"time"
)

const validYAML = `
issuer: http://localhost:9998
port: 9998
signing_key_file: ./sts_rsa.pem

upstream:
  issuer: https://idp.example.com
  client_id: sts-broker
  client_secret: brokersecret
  scopes: [openid, profile, email]

clients:
  - id: web-app
    secret: s3cret
    redirect_uris: [http://localhost:3000/callback]
    grant_types: [authorization_code, refresh_token]
    scopes: [openid, profile, email]
    audience: [api://my-api]
    access_token_lifetime: 15m
    dev_mode: true
  - id: batch-job
    secret: batchsecret
    grant_types: [client_credentials]
    scopes: [api.read]
    audience: [api://my-api]
`

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.Issuer != "http://localhost:9998" {
		t.Errorf("Issuer = %q", cfg.Issuer)
	}
	if cfg.Upstream.Issuer != "https://idp.example.com" {
		t.Errorf("Upstream.Issuer = %q", cfg.Upstream.Issuer)
	}
	if len(cfg.Clients) != 2 {
		t.Fatalf("len(Clients) = %d, want 2", len(cfg.Clients))
	}
	web := cfg.Clients[0]
	if got := web.EffectiveAccessTokenLifetime(); got != 15*time.Minute {
		t.Errorf("web-app lifetime = %v, want 15m", got)
	}
	if !web.HasGrant(GrantAuthorizationCode) || !web.HasGrant(GrantRefreshToken) {
		t.Errorf("web-app grants = %v", web.GrantTypes)
	}
	batch := cfg.Clients[1]
	if got := batch.EffectiveAccessTokenLifetime(); got != DefaultAccessTokenLifetime {
		t.Errorf("batch-job default lifetime = %v, want %v", got, DefaultAccessTokenLifetime)
	}
	if !batch.HasGrant(GrantClientCredentials) {
		t.Errorf("batch-job grants = %v", batch.GrantTypes)
	}
}

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse([]byte(`
issuer: https://sts.example.com
upstream:
  issuer: https://idp.example.com
  client_id: sts-broker
clients:
  - id: m2m
    secret: x
    grant_types: [client_credentials]
    scopes: [api.read]
`))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.Port != 9998 {
		t.Errorf("default Port = %d, want 9998", cfg.Port)
	}
	if cfg.SigningKeyFile != "sts_rsa.pem" {
		t.Errorf("default SigningKeyFile = %q", cfg.SigningKeyFile)
	}
	if len(cfg.Upstream.Scopes) == 0 {
		t.Error("default upstream scopes not applied")
	}
}

func TestParseRejections(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "code flow client without redirect uris",
			yaml: `
issuer: https://sts.example.com
upstream: {issuer: https://idp.example.com, client_id: b}
clients:
  - {id: web, secret: s, grant_types: [authorization_code], scopes: [openid]}
`,
			wantErr: "redirect uri",
		},
		{
			name: "client without secret",
			yaml: `
issuer: https://sts.example.com
upstream: {issuer: https://idp.example.com, client_id: b}
clients:
  - {id: m2m, grant_types: [client_credentials], scopes: [api.read]}
`,
			wantErr: "secret is required",
		},
		{
			name: "unknown grant type",
			yaml: `
issuer: https://sts.example.com
upstream: {issuer: https://idp.example.com, client_id: b}
clients:
  - {id: m2m, secret: s, grant_types: [password], scopes: [api.read]}
`,
			wantErr: "unsupported grant type",
		},
		{
			name: "refresh token without authorization code",
			yaml: `
issuer: https://sts.example.com
upstream: {issuer: https://idp.example.com, client_id: b}
clients:
  - {id: web, secret: s, grant_types: [refresh_token], scopes: [openid]}
`,
			wantErr: "requires authorization_code",
		},
		{
			name: "missing upstream issuer",
			yaml: `
issuer: https://sts.example.com
upstream: {client_id: b}
clients:
  - {id: m2m, secret: s, grant_types: [client_credentials], scopes: [api.read]}
`,
			wantErr: "upstream.issuer",
		},
		{
			name: "missing upstream client id",
			yaml: `
issuer: https://sts.example.com
upstream: {issuer: https://idp.example.com}
clients:
  - {id: m2m, secret: s, grant_types: [client_credentials], scopes: [api.read]}
`,
			wantErr: "upstream.client_id",
		},
		{
			name: "duplicate client ids",
			yaml: `
issuer: https://sts.example.com
upstream: {issuer: https://idp.example.com, client_id: b}
clients:
  - {id: m2m, secret: s, grant_types: [client_credentials], scopes: [api.read]}
  - {id: m2m, secret: s2, grant_types: [client_credentials], scopes: [api.read]}
`,
			wantErr: "duplicate client id",
		},
		{
			name: "no clients",
			yaml: `
issuer: https://sts.example.com
upstream: {issuer: https://idp.example.com, client_id: b}
clients: []
`,
			wantErr: "at least one client",
		},
		{
			name: "invalid issuer url",
			yaml: `
issuer: not-a-url
upstream: {issuer: https://idp.example.com, client_id: b}
clients:
  - {id: m2m, secret: s, grant_types: [client_credentials], scopes: [api.read]}
`,
			wantErr: "valid absolute URL",
		},
		{
			name: "invalid duration",
			yaml: `
issuer: https://sts.example.com
upstream: {issuer: https://idp.example.com, client_id: b}
clients:
  - {id: m2m, secret: s, grant_types: [client_credentials], scopes: [api.read], access_token_lifetime: nonsense}
`,
			wantErr: "invalid duration",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml))
			if err == nil {
				t.Fatalf("Parse() succeeded, want error containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Parse() error = %q, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}
