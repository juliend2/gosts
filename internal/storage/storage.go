// Package storage provides the in-memory op.Storage implementation backing
// the STS: clients come from static configuration, while auth requests,
// tokens and user sessions live in maps for the lifetime of the process.
package storage

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/antoinekop/oidc-sts/internal/config"
)

// authRequestTTL bounds how long a login may take before the request expires.
const authRequestTTL = 10 * time.Minute

const refreshTokenLifetime = 24 * time.Hour

// User is a session created from the claims of the upstream identity provider.
type User struct {
	ID                string
	Email             string
	EmailVerified     bool
	Name              string
	GivenName         string
	FamilyName        string
	PreferredUsername string
}

// Token records an issued access token (by id; the JWT itself is not stored).
type Token struct {
	ID             string
	ClientID       string
	RefreshTokenID string
	Subject        string
	Audience       []string
	Scopes         []string
	Expiration     time.Time
}

// RefreshToken records an issued refresh token. The token value doubles as its id.
type RefreshToken struct {
	ID            string
	ClientID      string
	UserID        string
	Audience      []string
	Scopes        []string
	AuthTime      time.Time
	AMR           []string
	Expiration    time.Time
	AccessTokenID string
}

var (
	_ op.Storage                    = &Storage{}
	_ op.ClientCredentialsStorage   = &Storage{}
	_ op.CanSetUserinfoFromRequest  = &Storage{}
)

type Storage struct {
	mu            sync.Mutex
	clients       map[string]*Client
	authRequests  map[string]*AuthRequest
	codes         map[string]string // auth code -> auth request id
	tokens        map[string]*Token
	refreshTokens map[string]*RefreshToken
	users         map[string]*User
	signingKey    *SigningKey

	now func() time.Time // injectable for tests
}

func New(clients []config.Client, signingKey *SigningKey) *Storage {
	s := &Storage{
		clients:       make(map[string]*Client, len(clients)),
		authRequests:  make(map[string]*AuthRequest),
		codes:         make(map[string]string),
		tokens:        make(map[string]*Token),
		refreshTokens: make(map[string]*RefreshToken),
		users:         make(map[string]*User),
		signingKey:    signingKey,
		now:           time.Now,
	}
	for _, c := range clients {
		s.clients[c.ID] = &Client{cfg: c}
	}
	return s
}

// UpsertUser stores or refreshes a user session mapped from upstream claims.
func (s *Storage) UpsertUser(u *User) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[u.ID] = u
}

// GetUser returns a stored user session, or nil.
func (s *Storage) GetUser(id string) *User {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.users[id]
}

// CompleteAuthRequest marks a pending auth request as successfully
// authenticated for the given user. Called after the upstream callback.
func (s *Storage) CompleteAuthRequest(id, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.authRequests[id]
	if !ok || s.expired(req) {
		return fmt.Errorf("auth request not found or expired")
	}
	req.UserID = userID
	req.done = true
	req.authTime = s.now()
	return nil
}

// CreateAuthRequest implements op.Storage.
func (s *Storage) CreateAuthRequest(ctx context.Context, req *oidc.AuthRequest, userID string) (op.AuthRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupExpiredLocked()

	if len(req.Prompt) == 1 && req.Prompt[0] == "none" {
		// Logins always go through the upstream IdP, so prompt=none can never succeed.
		return nil, oidc.ErrLoginRequired()
	}
	client, ok := s.clients[req.ClientID]
	if !ok {
		return nil, fmt.Errorf("client not found")
	}
	request := newAuthRequest(req, uuid.NewString(), client.audience(), s.now())
	request.UserID = userID
	s.authRequests[request.ID] = request
	return request, nil
}

// AuthRequestByID implements op.Storage.
func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.authRequests[id]
	if !ok || s.expired(req) {
		return nil, fmt.Errorf("auth request not found or expired")
	}
	return req, nil
}

// AuthRequestByCode implements op.Storage.
func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.codes[code]
	if !ok {
		return nil, fmt.Errorf("code invalid or expired")
	}
	req, ok := s.authRequests[id]
	if !ok || s.expired(req) {
		return nil, fmt.Errorf("auth request not found or expired")
	}
	return req, nil
}

// SaveAuthCode implements op.Storage.
func (s *Storage) SaveAuthCode(ctx context.Context, id, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.authRequests[id]; !ok {
		return fmt.Errorf("auth request not found")
	}
	s.codes[code] = id
	return nil
}

// DeleteAuthRequest implements op.Storage.
func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteAuthRequestLocked(id)
	return nil
}

func (s *Storage) deleteAuthRequestLocked(id string) {
	delete(s.authRequests, id)
	for code, requestID := range s.codes {
		if requestID == id {
			delete(s.codes, code)
		}
	}
}

func (s *Storage) expired(req *AuthRequest) bool {
	return s.now().After(req.CreationDate.Add(authRequestTTL))
}

func (s *Storage) cleanupExpiredLocked() {
	for id, req := range s.authRequests {
		if s.expired(req) {
			s.deleteAuthRequestLocked(id)
		}
	}
}

// CreateAccessToken implements op.Storage.
func (s *Storage) CreateAccessToken(ctx context.Context, request op.TokenRequest) (string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token := s.newAccessTokenLocked(request, "")
	return token.ID, token.Expiration, nil
}

// CreateAccessAndRefreshTokens implements op.Storage.
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, request op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	clientID := clientIDFromRequest(request)
	client, ok := s.clients[clientID]
	if !ok || !client.cfg.HasGrant(config.GrantRefreshToken) {
		return "", "", time.Time{}, fmt.Errorf("client %q is not allowed to use refresh tokens", clientID)
	}

	if currentRefreshToken != "" {
		// Refresh token grant: rotate the token, invalidating the old one
		// and the access token issued with it.
		old, ok := s.refreshTokens[currentRefreshToken]
		if !ok {
			return "", "", time.Time{}, fmt.Errorf("invalid refresh token")
		}
		delete(s.refreshTokens, currentRefreshToken)
		delete(s.tokens, old.AccessTokenID)
		if s.now().After(old.Expiration) {
			return "", "", time.Time{}, fmt.Errorf("refresh token expired")
		}
	}

	refreshTokenID := uuid.NewString()
	accessToken := s.newAccessTokenLocked(request, refreshTokenID)
	authTime, amr := s.now(), []string{"ext"}
	if req, ok := request.(*AuthRequest); ok {
		authTime, amr = req.authTime, req.GetAMR()
	}
	s.refreshTokens[refreshTokenID] = &RefreshToken{
		ID:            refreshTokenID,
		ClientID:      clientID,
		UserID:        request.GetSubject(),
		Audience:      request.GetAudience(),
		Scopes:        request.GetScopes(),
		AuthTime:      authTime,
		AMR:           amr,
		Expiration:    s.now().Add(refreshTokenLifetime),
		AccessTokenID: accessToken.ID,
	}
	return accessToken.ID, refreshTokenID, accessToken.Expiration, nil
}

func (s *Storage) newAccessTokenLocked(request op.TokenRequest, refreshTokenID string) *Token {
	clientID := clientIDFromRequest(request)
	lifetime := config.DefaultAccessTokenLifetime
	if client, ok := s.clients[clientID]; ok {
		lifetime = client.cfg.EffectiveAccessTokenLifetime()
	}
	token := &Token{
		ID:             uuid.NewString(),
		ClientID:       clientID,
		RefreshTokenID: refreshTokenID,
		Subject:        request.GetSubject(),
		Audience:       request.GetAudience(),
		Scopes:         request.GetScopes(),
		Expiration:     s.now().Add(lifetime),
	}
	s.tokens[token.ID] = token
	return token
}

// TokenRequestByRefreshToken implements op.Storage.
func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, refreshToken string) (op.RefreshTokenRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.refreshTokens[refreshToken]
	if !ok || s.now().After(token.Expiration) {
		return nil, op.ErrInvalidRefreshToken
	}
	return &refreshTokenRequest{token}, nil
}

// TerminateSession implements op.Storage.
func (s *Storage) TerminateSession(ctx context.Context, userID, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, token := range s.tokens {
		if token.ClientID == clientID && token.Subject == userID {
			delete(s.tokens, id)
			delete(s.refreshTokens, token.RefreshTokenID)
		}
	}
	return nil
}

// GetRefreshTokenInfo implements op.Storage.
func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID, token string) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	refreshToken, ok := s.refreshTokens[token]
	if !ok {
		return "", "", op.ErrInvalidRefreshToken
	}
	return refreshToken.UserID, refreshToken.ID, nil
}

// RevokeToken implements op.Storage.
func (s *Storage) RevokeToken(ctx context.Context, tokenOrTokenID, userID, clientID string) *oidc.Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if accessToken, ok := s.tokens[tokenOrTokenID]; ok {
		if accessToken.ClientID != clientID {
			return oidc.ErrInvalidClient().WithDescription("token was not issued for this client")
		}
		delete(s.tokens, accessToken.ID)
		return nil
	}
	if refreshToken, ok := s.refreshTokens[tokenOrTokenID]; ok {
		if refreshToken.ClientID != clientID {
			return oidc.ErrInvalidClient().WithDescription("token was not issued for this client")
		}
		delete(s.refreshTokens, refreshToken.ID)
		delete(s.tokens, refreshToken.AccessTokenID)
	}
	// Unknown tokens are already "revoked"; per RFC 7009 this is a success.
	return nil
}

// SigningKey implements op.Storage.
func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	return s.signingKey, nil
}

// SignatureAlgorithms implements op.Storage.
func (s *Storage) SignatureAlgorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}

// KeySet implements op.Storage.
func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) {
	return []op.Key{s.signingKey.Public()}, nil
}

// GetClientByClientID implements op.Storage.
func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.clients[clientID]
	if !ok {
		return nil, fmt.Errorf("client not found")
	}
	return client, nil
}

// AuthorizeClientIDSecret implements op.Storage.
func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.clients[clientID]
	if !ok || client.cfg.Secret != clientSecret {
		return fmt.Errorf("invalid client id or secret")
	}
	return nil
}

// SetUserinfoFromScopes implements op.Storage. It is deprecated in favor of
// SetUserinfoFromRequest and intentionally left empty.
func (s *Storage) SetUserinfoFromScopes(ctx context.Context, userinfo *oidc.UserInfo, userID, clientID string, scopes []string) error {
	return nil
}

// SetUserinfoFromRequest implements op.CanSetUserinfoFromRequest; it asserts
// the id_token claims.
func (s *Storage) SetUserinfoFromRequest(ctx context.Context, userinfo *oidc.UserInfo, request op.IDTokenRequest, scopes []string) error {
	return s.setUserinfo(userinfo, request.GetSubject(), scopes)
}

// SetUserinfoFromToken implements op.Storage; it serves the userinfo endpoint.
func (s *Storage) SetUserinfoFromToken(ctx context.Context, userinfo *oidc.UserInfo, tokenID, subject, origin string) error {
	token, err := s.validToken(tokenID)
	if err != nil {
		return err
	}
	return s.setUserinfo(userinfo, token.Subject, token.Scopes)
}

// SetIntrospectionFromToken implements op.Storage.
func (s *Storage) SetIntrospectionFromToken(ctx context.Context, introspection *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	token, err := s.validToken(tokenID)
	if err != nil {
		return err
	}
	for _, aud := range token.Audience {
		if aud == clientID {
			userinfo := new(oidc.UserInfo)
			if err := s.setUserinfo(userinfo, subject, token.Scopes); err != nil {
				return err
			}
			introspection.SetUserInfo(userinfo)
			introspection.Scope = token.Scopes
			introspection.ClientID = token.ClientID
			introspection.Expiration = oidc.FromTime(token.Expiration)
			return nil
		}
	}
	return fmt.Errorf("token is not valid for this client")
}

func (s *Storage) validToken(tokenID string) (*Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.tokens[tokenID]
	if !ok {
		return nil, fmt.Errorf("token is invalid")
	}
	if s.now().After(token.Expiration) {
		return nil, fmt.Errorf("token is expired")
	}
	return token, nil
}

func (s *Storage) setUserinfo(userinfo *oidc.UserInfo, userID string, scopes []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.users[userID]
	if !ok {
		// client_credentials tokens have the client as subject; there is no
		// user session and nothing to assert beyond the subject itself.
		if _, isClient := s.clients[userID]; isClient {
			userinfo.Subject = userID
			return nil
		}
		return fmt.Errorf("user not found")
	}
	for _, scope := range scopes {
		switch scope {
		case oidc.ScopeOpenID:
			userinfo.Subject = user.ID
		case oidc.ScopeEmail:
			userinfo.Email = user.Email
			userinfo.EmailVerified = oidc.Bool(user.EmailVerified)
		case oidc.ScopeProfile:
			userinfo.Name = user.Name
			userinfo.GivenName = user.GivenName
			userinfo.FamilyName = user.FamilyName
			userinfo.PreferredUsername = user.PreferredUsername
		}
	}
	return nil
}

// GetPrivateClaimsFromScopes implements op.Storage. The STS has no custom
// claim mapping rules; scope values themselves are carried in the token.
func (s *Storage) GetPrivateClaimsFromScopes(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	return nil, nil
}

// GetKeyByIDAndClientID implements op.Storage (JWT profile client auth, unsupported).
func (s *Storage) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	return nil, fmt.Errorf("private_key_jwt client authentication is not supported")
}

// ValidateJWTProfileScopes implements op.Storage (JWT profile grant, unsupported).
func (s *Storage) ValidateJWTProfileScopes(ctx context.Context, userID string, scopes []string) ([]string, error) {
	return nil, fmt.Errorf("JWT profile grant is not supported")
}

// Health implements op.Storage.
func (s *Storage) Health(ctx context.Context) error {
	return nil
}

// ClientCredentials implements op.ClientCredentialsStorage; it authenticates
// a client for the client_credentials grant.
func (s *Storage) ClientCredentials(ctx context.Context, clientID, clientSecret string) (op.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.clients[clientID]
	if !ok || client.cfg.Secret != clientSecret {
		return nil, fmt.Errorf("invalid client id or secret")
	}
	if !client.cfg.HasGrant(config.GrantClientCredentials) {
		return nil, fmt.Errorf("client is not allowed to use the client_credentials grant")
	}
	return client, nil
}

// ClientCredentialsTokenRequest implements op.ClientCredentialsStorage.
func (s *Storage) ClientCredentialsTokenRequest(ctx context.Context, clientID string, scopes []string) (op.TokenRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.clients[clientID]
	if !ok {
		return nil, fmt.Errorf("client not found")
	}
	granted := client.allowedScopes(scopes)
	if len(scopes) > 0 && len(granted) == 0 {
		return nil, oidc.ErrInvalidScope().WithDescription("requested scopes %q are not allowed for this client", strings.Join(scopes, " "))
	}
	if len(granted) == 0 {
		granted = client.cfg.Scopes
	}
	return &tokenRequest{
		clientID: clientID,
		subject:  clientID,
		audience: client.audience(),
		scopes:   granted,
	}, nil
}

// tokenRequest is the op.TokenRequest for the client_credentials grant.
type tokenRequest struct {
	clientID string
	subject  string
	audience []string
	scopes   []string
}

func (t *tokenRequest) GetSubject() string    { return t.subject }
func (t *tokenRequest) GetAudience() []string { return t.audience }
func (t *tokenRequest) GetScopes() []string   { return t.scopes }

// refreshTokenRequest adapts a RefreshToken to op.RefreshTokenRequest.
type refreshTokenRequest struct {
	token *RefreshToken
}

func (r *refreshTokenRequest) GetAMR() []string             { return r.token.AMR }
func (r *refreshTokenRequest) GetAudience() []string        { return r.token.Audience }
func (r *refreshTokenRequest) GetAuthTime() time.Time       { return r.token.AuthTime }
func (r *refreshTokenRequest) GetClientID() string          { return r.token.ClientID }
func (r *refreshTokenRequest) GetScopes() []string          { return r.token.Scopes }
func (r *refreshTokenRequest) GetSubject() string           { return r.token.UserID }
func (r *refreshTokenRequest) SetCurrentScopes(scopes []string) { r.token.Scopes = scopes }

func clientIDFromRequest(req op.TokenRequest) string {
	switch r := req.(type) {
	case *AuthRequest:
		return r.ClientID
	case *tokenRequest:
		return r.clientID
	case *refreshTokenRequest:
		return r.token.ClientID
	}
	if r, ok := req.(interface{ GetClientID() string }); ok {
		return r.GetClientID()
	}
	return ""
}
