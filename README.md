# oidc-sts

A simple OIDC Security Token Service (STS) in Go, built on
[zitadel/oidc](https://github.com/zitadel/oidc) v3.

The STS is an **OpenID Provider toward your applications** and a **relying
party toward one external identity provider**:

- **Authorization code flow** — logins are brokered to the configured upstream
  OIDC provider (resolved via discovery, so Entra ID, Keycloak, Auth0, Dex,
  ... are swappable by config). The STS verifies the upstream `id_token`,
  maps its claims to a local session and issues its own tokens.
- **client_credentials flow** — machine-to-machine clients get tokens
  directly from the STS.
- **Tokens** — RS256-signed JWT access tokens (plus ID tokens), with the
  public key published on the JWKS endpoint. Audience and scopes per client.
- **Clients** — statically configured in YAML; all clients are confidential.

```
App (RP) ──authorize──▶ STS /authorize ──redirect──▶ External IdP /authorize
                          │   ◀──────── /login/callback ◀───────────┘
App ◀── STS auth code ────┘
App ──code──▶ STS /oauth/token ──▶ STS-issued RS256 JWT + ID token

M2M client ──client_credentials──▶ STS /oauth/token ──▶ RS256 JWT
```

## Quick start

```sh
go build ./...
go run ./cmd/sts -config config.yaml
```

On first start the STS generates an RSA signing key at `signing_key_file`.
The key id is derived from the public key, so tokens stay verifiable across
restarts as long as the file is kept.

### Endpoints

| Path | Purpose |
|---|---|
| `/.well-known/openid-configuration` | discovery document |
| `/authorize` | authorization endpoint (code flow) |
| `/oauth/token` | token endpoint (code, refresh, client_credentials) |
| `/keys` | JWKS with the RS256 signing key |
| `/userinfo` | userinfo endpoint |
| `/oauth/introspect` | token introspection |
| `/revoke` | token revocation |

### client_credentials example

```sh
curl -u batch-job:also-change-me \
  -d "grant_type=client_credentials&scope=api.read" \
  http://localhost:9998/oauth/token
```

The returned `access_token` is a JWT with `iss` = the STS issuer, `sub` =
the client id, and `aud` = the client's configured audience — verify it
offline against `http://localhost:9998/keys`.

## Configuration reference

```yaml
issuer: http://localhost:9998   # must match the public URL of the STS
port: 9998                      # listen port (default 9998)
signing_key_file: ./sts_rsa.pem # RSA key PEM, generated if missing

upstream:                       # the external identity provider
  issuer: https://idp.example.com  # OIDC discovery is used from here
  client_id: sts-broker            # the STS's own client at the upstream
  client_secret: "..."
  scopes: [openid, profile, email] # scopes requested upstream (default shown)

clients:
  - id: web-app
    secret: "..."                  # required; all clients are confidential
    redirect_uris: [...]           # required for authorization_code
    grant_types: [...]             # authorization_code, refresh_token, client_credentials
    scopes: [...]                  # scopes this client may request
    audience: [...]                # aud values for issued tokens (client id is always added)
    access_token_lifetime: 15m     # optional, default 15m
    dev_mode: false                # allow http:// redirect uris (development only)
```

The redirect URI to register **at the upstream provider** for the STS itself
is `{issuer}/login/callback`.

## Tests

```sh
go test ./...
```

This includes hermetic end-to-end tests (`internal/e2e`) that run the whole
STS and a fake upstream OIDC provider in-process and drive the complete
brokered code flow, refresh token rotation, the client_credentials grant and
the relevant failure paths — no Docker or network access needed. To test
against a real upstream, run e.g. [Dex](https://dexidp.io/) locally and point
`upstream.issuer` at it.

## Scope and limitations (first iteration)

- State (sessions, auth codes, refresh tokens) is **in-memory**: a restart
  logs everyone out, and only a single instance can run.
- No key rotation, dynamic client registration, or public/PKCE-only clients
  (PKCE itself is supported for the configured confidential clients).
- One upstream identity provider.
- Client secrets are compared in plain text from the config file; protect the
  config accordingly.
