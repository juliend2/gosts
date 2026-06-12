// Package config defines the YAML configuration of the STS:
// the issuer identity, the upstream identity provider used for
// brokered logins and the statically registered OAuth/OIDC clients.
package config

import (
	"fmt"
	"net/url"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Grant type values accepted in client configuration.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantClientCredentials = "client_credentials"
)

// DefaultAccessTokenLifetime is used when a client does not configure one.
const DefaultAccessTokenLifetime = 15 * time.Minute

// Duration wraps time.Duration so values like "15m" can be used in YAML.
type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return fmt.Errorf("duration must be a string like \"15m\": %w", err)
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

type Config struct {
	Issuer         string   `yaml:"issuer"`
	Port           int      `yaml:"port"`
	SigningKeyFile string   `yaml:"signing_key_file"`
	Upstream       Upstream `yaml:"upstream"`
	Clients        []Client `yaml:"clients"`
}

// Upstream is the external OIDC identity provider the STS brokers
// authorization code flows to. Endpoints are resolved via discovery
// from the issuer URL.
type Upstream struct {
	Issuer       string   `yaml:"issuer"`
	ClientID     string   `yaml:"client_id"`
	ClientSecret string   `yaml:"client_secret"`
	Scopes       []string `yaml:"scopes"`
}

type Client struct {
	ID                  string   `yaml:"id"`
	Secret              string   `yaml:"secret"`
	RedirectURIs        []string `yaml:"redirect_uris"`
	GrantTypes          []string `yaml:"grant_types"`
	Scopes              []string `yaml:"scopes"`
	Audience            []string `yaml:"audience"`
	AccessTokenLifetime Duration `yaml:"access_token_lifetime"`
	// DevMode allows non-https redirect URIs; only use for local development.
	DevMode bool `yaml:"dev_mode"`
}

// HasGrant reports whether the client is configured for the given grant type.
func (c *Client) HasGrant(grant string) bool {
	for _, g := range c.GrantTypes {
		if g == grant {
			return true
		}
	}
	return false
}

// EffectiveAccessTokenLifetime returns the configured lifetime or the default.
func (c *Client) EffectiveAccessTokenLifetime() time.Duration {
	if c.AccessTokenLifetime > 0 {
		return time.Duration(c.AccessTokenLifetime)
	}
	return DefaultAccessTokenLifetime
}

// Load reads and validates a config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(data)
}

// Parse decodes and validates raw YAML config.
func Parse(data []byte) (*Config, error) {
	cfg := new(Config)
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) Validate() error {
	if err := validateURL("issuer", c.Issuer); err != nil {
		return err
	}
	if c.Port == 0 {
		c.Port = 9998
	}
	if c.SigningKeyFile == "" {
		c.SigningKeyFile = "sts_rsa.pem"
	}
	if err := validateURL("upstream.issuer", c.Upstream.Issuer); err != nil {
		return err
	}
	if c.Upstream.ClientID == "" {
		return fmt.Errorf("upstream.client_id is required")
	}
	if len(c.Upstream.Scopes) == 0 {
		c.Upstream.Scopes = []string{"openid", "profile", "email"}
	}
	if len(c.Clients) == 0 {
		return fmt.Errorf("at least one client must be configured")
	}
	seen := make(map[string]bool, len(c.Clients))
	for i := range c.Clients {
		if err := c.Clients[i].validate(); err != nil {
			return err
		}
		if seen[c.Clients[i].ID] {
			return fmt.Errorf("client %q: duplicate client id", c.Clients[i].ID)
		}
		seen[c.Clients[i].ID] = true
	}
	return nil
}

func (c *Client) validate() error {
	if c.ID == "" {
		return fmt.Errorf("client id is required")
	}
	if c.Secret == "" {
		return fmt.Errorf("client %q: secret is required (only confidential clients are supported)", c.ID)
	}
	if len(c.GrantTypes) == 0 {
		return fmt.Errorf("client %q: at least one grant type is required", c.ID)
	}
	for _, g := range c.GrantTypes {
		switch g {
		case GrantAuthorizationCode, GrantRefreshToken, GrantClientCredentials:
		default:
			return fmt.Errorf("client %q: unsupported grant type %q", c.ID, g)
		}
	}
	if c.HasGrant(GrantRefreshToken) && !c.HasGrant(GrantAuthorizationCode) {
		return fmt.Errorf("client %q: refresh_token grant requires authorization_code grant", c.ID)
	}
	if c.HasGrant(GrantAuthorizationCode) && len(c.RedirectURIs) == 0 {
		return fmt.Errorf("client %q: authorization_code grant requires at least one redirect uri", c.ID)
	}
	if len(c.Scopes) == 0 {
		return fmt.Errorf("client %q: at least one scope is required", c.ID)
	}
	return nil
}

func validateURL(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%s must be a valid absolute URL, got %q", field, value)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%s must use http or https, got %q", field, value)
	}
	return nil
}
