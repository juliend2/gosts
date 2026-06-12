package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/antoinekop/oidc-sts/internal/config"
)

func testClients() []config.Client {
	return []config.Client{
		{
			ID:           "web-app",
			Secret:       "websecret",
			RedirectURIs: []string{"http://localhost:3000/callback"},
			GrantTypes:   []string{config.GrantAuthorizationCode, config.GrantRefreshToken},
			Scopes:       []string{"openid", "profile", "email", "offline_access"},
			Audience:     []string{"api://my-api"},
		},
		{
			ID:         "batch-job",
			Secret:     "batchsecret",
			GrantTypes: []string{config.GrantClientCredentials},
			Scopes:     []string{"api.read", "api.write"},
			Audience:   []string{"api://my-api"},
		},
	}
}

func newTestStorage(t *testing.T) *Storage {
	t.Helper()
	key, err := LoadOrGenerateKey(filepath.Join(t.TempDir(), "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return New(testClients(), key)
}

func newOIDCAuthRequest() *oidc.AuthRequest {
	return &oidc.AuthRequest{
		ClientID:     "web-app",
		RedirectURI:  "http://localhost:3000/callback",
		State:        "client-state",
		Nonce:        "nonce-1",
		Scopes:       []string{"openid", "email"},
		ResponseType: oidc.ResponseTypeCode,
	}
}

func TestAuthRequestLifecycle(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()

	created, err := s.CreateAuthRequest(ctx, newOIDCAuthRequest(), "")
	if err != nil {
		t.Fatalf("CreateAuthRequest() error = %v", err)
	}
	id := created.GetID()
	if id == "" {
		t.Fatal("auth request id is empty")
	}
	if got := created.GetAudience(); len(got) != 2 || got[0] != "api://my-api" || got[1] != "web-app" {
		t.Errorf("audience = %v, want [api://my-api web-app]", got)
	}
	if created.Done() {
		t.Error("new auth request is already done")
	}

	if err := s.CompleteAuthRequest(id, "user-1"); err != nil {
		t.Fatalf("CompleteAuthRequest() error = %v", err)
	}
	loaded, err := s.AuthRequestByID(ctx, id)
	if err != nil {
		t.Fatalf("AuthRequestByID() error = %v", err)
	}
	if !loaded.Done() || loaded.GetSubject() != "user-1" {
		t.Errorf("after complete: done=%v subject=%q", loaded.Done(), loaded.GetSubject())
	}

	if err := s.SaveAuthCode(ctx, id, "code-1"); err != nil {
		t.Fatalf("SaveAuthCode() error = %v", err)
	}
	byCode, err := s.AuthRequestByCode(ctx, "code-1")
	if err != nil {
		t.Fatalf("AuthRequestByCode() error = %v", err)
	}
	if byCode.GetID() != id {
		t.Errorf("AuthRequestByCode() id = %q, want %q", byCode.GetID(), id)
	}

	if err := s.DeleteAuthRequest(ctx, id); err != nil {
		t.Fatalf("DeleteAuthRequest() error = %v", err)
	}
	if _, err := s.AuthRequestByCode(ctx, "code-1"); err == nil {
		t.Error("code still valid after DeleteAuthRequest, replay possible")
	}
	if _, err := s.AuthRequestByID(ctx, id); err == nil {
		t.Error("auth request still loadable after delete")
	}
}

func TestAuthRequestExpiry(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()

	current := time.Now()
	s.now = func() time.Time { return current }

	created, err := s.CreateAuthRequest(ctx, newOIDCAuthRequest(), "")
	if err != nil {
		t.Fatal(err)
	}
	id := created.GetID()

	current = current.Add(authRequestTTL + time.Minute)
	if _, err := s.AuthRequestByID(ctx, id); err == nil {
		t.Error("expired auth request still loadable")
	}
	if err := s.CompleteAuthRequest(id, "user-1"); err == nil {
		t.Error("expired auth request can still be completed")
	}

	// The next CreateAuthRequest sweeps expired entries.
	if _, err := s.CreateAuthRequest(ctx, newOIDCAuthRequest(), ""); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if _, stillThere := s.authRequests[id]; stillThere {
		t.Error("expired auth request was not cleaned up")
	}
	s.mu.Unlock()
}

func TestPromptNoneRejected(t *testing.T) {
	s := newTestStorage(t)
	req := newOIDCAuthRequest()
	req.Prompt = []string{"none"}
	if _, err := s.CreateAuthRequest(context.Background(), req, ""); err == nil {
		t.Error("prompt=none accepted, but the STS can never satisfy it")
	}
}

func TestClientLookupAndSecret(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()

	client, err := s.GetClientByClientID(ctx, "web-app")
	if err != nil {
		t.Fatalf("GetClientByClientID() error = %v", err)
	}
	if client.AccessTokenType() != op.AccessTokenTypeJWT {
		t.Errorf("AccessTokenType = %v, want JWT", client.AccessTokenType())
	}
	if _, err := s.GetClientByClientID(ctx, "nope"); err == nil {
		t.Error("unknown client id accepted")
	}

	if err := s.AuthorizeClientIDSecret(ctx, "web-app", "websecret"); err != nil {
		t.Errorf("correct secret rejected: %v", err)
	}
	if err := s.AuthorizeClientIDSecret(ctx, "web-app", "wrong"); err == nil {
		t.Error("wrong secret accepted")
	}
	if err := s.AuthorizeClientIDSecret(ctx, "nope", "websecret"); err == nil {
		t.Error("unknown client accepted")
	}
}

func TestClientCredentials(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()

	if _, err := s.ClientCredentials(ctx, "batch-job", "batchsecret"); err != nil {
		t.Errorf("valid client credentials rejected: %v", err)
	}
	if _, err := s.ClientCredentials(ctx, "batch-job", "wrong"); err == nil {
		t.Error("wrong secret accepted")
	}
	// web-app does not have the client_credentials grant.
	if _, err := s.ClientCredentials(ctx, "web-app", "websecret"); err == nil {
		t.Error("code-flow-only client allowed to use client_credentials")
	}

	req, err := s.ClientCredentialsTokenRequest(ctx, "batch-job", []string{"api.read"})
	if err != nil {
		t.Fatalf("ClientCredentialsTokenRequest() error = %v", err)
	}
	if req.GetSubject() != "batch-job" {
		t.Errorf("subject = %q, want client id", req.GetSubject())
	}
	if got := req.GetScopes(); len(got) != 1 || got[0] != "api.read" {
		t.Errorf("scopes = %v, want [api.read]", got)
	}
	if got := req.GetAudience(); len(got) != 2 || got[0] != "api://my-api" || got[1] != "batch-job" {
		t.Errorf("audience = %v", got)
	}

	// Disallowed scopes are rejected outright.
	if _, err := s.ClientCredentialsTokenRequest(ctx, "batch-job", []string{"admin"}); err == nil {
		t.Error("disallowed scope accepted")
	}
	// No scopes requested: all configured scopes are granted.
	req, err = s.ClientCredentialsTokenRequest(ctx, "batch-job", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := req.GetScopes(); len(got) != 2 {
		t.Errorf("default scopes = %v, want all configured", got)
	}
}

// completeCodeFlow creates and completes an auth request so token creation
// has a realistic request to work from.
func completeCodeFlow(t *testing.T, s *Storage, scopes []string) op.AuthRequest {
	t.Helper()
	ctx := context.Background()
	oidcReq := newOIDCAuthRequest()
	oidcReq.Scopes = scopes
	created, err := s.CreateAuthRequest(ctx, oidcReq, "")
	if err != nil {
		t.Fatal(err)
	}
	s.UpsertUser(&User{
		ID: "user-1", Email: "ada@example.com", EmailVerified: true,
		Name: "Ada Lovelace", GivenName: "Ada", FamilyName: "Lovelace",
	})
	if err := s.CompleteAuthRequest(created.GetID(), "user-1"); err != nil {
		t.Fatal(err)
	}
	req, err := s.AuthRequestByID(ctx, created.GetID())
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestCreateAccessToken(t *testing.T) {
	s := newTestStorage(t)
	req := completeCodeFlow(t, s, []string{"openid", "email"})

	id, exp, err := s.CreateAccessToken(context.Background(), req.(*AuthRequest))
	if err != nil {
		t.Fatalf("CreateAccessToken() error = %v", err)
	}
	if id == "" || exp.IsZero() {
		t.Fatalf("token id=%q exp=%v", id, exp)
	}
	until := time.Until(exp)
	if until <= 0 || until > config.DefaultAccessTokenLifetime+time.Minute {
		t.Errorf("expiration %v not within default lifetime", until)
	}
}

func TestRefreshTokenLifecycle(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()
	req := completeCodeFlow(t, s, []string{"openid", "offline_access"})

	accessID, refreshToken, _, err := s.CreateAccessAndRefreshTokens(ctx, req.(*AuthRequest), "")
	if err != nil {
		t.Fatalf("CreateAccessAndRefreshTokens() error = %v", err)
	}
	if refreshToken == "" {
		t.Fatal("no refresh token issued")
	}

	rtReq, err := s.TokenRequestByRefreshToken(ctx, refreshToken)
	if err != nil {
		t.Fatalf("TokenRequestByRefreshToken() error = %v", err)
	}
	if rtReq.GetSubject() != "user-1" || rtReq.GetClientID() != "web-app" {
		t.Errorf("refresh request subject=%q client=%q", rtReq.GetSubject(), rtReq.GetClientID())
	}

	// Rotation: exchanging the refresh token invalidates it and the old access token.
	newAccessID, newRefreshToken, _, err := s.CreateAccessAndRefreshTokens(ctx, rtReq, refreshToken)
	if err != nil {
		t.Fatalf("rotation error = %v", err)
	}
	if newRefreshToken == refreshToken {
		t.Error("refresh token was not rotated")
	}
	if _, err := s.TokenRequestByRefreshToken(ctx, refreshToken); err == nil {
		t.Error("old refresh token still valid after rotation")
	}
	if _, err := s.validToken(accessID); err == nil {
		t.Error("old access token still valid after rotation")
	}
	if _, err := s.validToken(newAccessID); err != nil {
		t.Errorf("new access token invalid: %v", err)
	}

	userID, tokenID, err := s.GetRefreshTokenInfo(ctx, "web-app", newRefreshToken)
	if err != nil || userID != "user-1" || tokenID != newRefreshToken {
		t.Errorf("GetRefreshTokenInfo() = %q, %q, %v", userID, tokenID, err)
	}
	if _, _, err := s.GetRefreshTokenInfo(ctx, "web-app", "not-a-refresh-token"); err != op.ErrInvalidRefreshToken {
		t.Errorf("GetRefreshTokenInfo() on garbage = %v, want ErrInvalidRefreshToken", err)
	}
}

func TestRefreshTokenOnlyForAllowedClients(t *testing.T) {
	s := newTestStorage(t)
	// batch-job has no refresh_token grant.
	req := &tokenRequest{clientID: "batch-job", subject: "batch-job", scopes: []string{"api.read"}}
	if _, _, _, err := s.CreateAccessAndRefreshTokens(context.Background(), req, ""); err == nil {
		t.Error("refresh token issued to client without refresh_token grant")
	}
}

func TestUserinfoAndIntrospection(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()
	req := completeCodeFlow(t, s, []string{"openid", "email", "profile"})
	tokenID, _, err := s.CreateAccessToken(ctx, req.(*AuthRequest))
	if err != nil {
		t.Fatal(err)
	}

	userinfo := new(oidc.UserInfo)
	if err := s.SetUserinfoFromToken(ctx, userinfo, tokenID, "user-1", ""); err != nil {
		t.Fatalf("SetUserinfoFromToken() error = %v", err)
	}
	if userinfo.Subject != "user-1" || userinfo.Email != "ada@example.com" || userinfo.Name != "Ada Lovelace" {
		t.Errorf("userinfo = subject:%q email:%q name:%q", userinfo.Subject, userinfo.Email, userinfo.Name)
	}

	introspection := new(oidc.IntrospectionResponse)
	if err := s.SetIntrospectionFromToken(ctx, introspection, tokenID, "user-1", "web-app"); err != nil {
		t.Fatalf("SetIntrospectionFromToken() error = %v", err)
	}
	if introspection.ClientID != "web-app" {
		t.Errorf("introspection client = %q", introspection.ClientID)
	}
	// A client outside the token audience must not introspect successfully.
	if err := s.SetIntrospectionFromToken(ctx, new(oidc.IntrospectionResponse), tokenID, "user-1", "batch-job"); err == nil {
		t.Error("introspection succeeded for client outside the audience")
	}

	// Expired tokens are rejected.
	s.now = func() time.Time { return time.Now().Add(time.Hour) }
	if err := s.SetUserinfoFromToken(ctx, new(oidc.UserInfo), tokenID, "user-1", ""); err == nil {
		t.Error("expired token still accepted by userinfo")
	}
}

func TestRevokeAndTerminate(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()
	req := completeCodeFlow(t, s, []string{"openid", "offline_access"})

	accessID, refreshToken, _, err := s.CreateAccessAndRefreshTokens(ctx, req.(*AuthRequest), "")
	if err != nil {
		t.Fatal(err)
	}

	if oidcErr := s.RevokeToken(ctx, accessID, "user-1", "batch-job"); oidcErr == nil {
		t.Error("another client could revoke the token")
	}
	if oidcErr := s.RevokeToken(ctx, refreshToken, "", "web-app"); oidcErr != nil {
		t.Fatalf("RevokeToken(refresh) error = %v", oidcErr)
	}
	if _, err := s.TokenRequestByRefreshToken(ctx, refreshToken); err == nil {
		t.Error("refresh token usable after revocation")
	}
	if _, err := s.validToken(accessID); err == nil {
		t.Error("access token usable after refresh token revocation")
	}

	accessID, _, _, err = s.CreateAccessAndRefreshTokens(ctx, req.(*AuthRequest), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.TerminateSession(ctx, "user-1", "web-app"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.validToken(accessID); err == nil {
		t.Error("access token usable after session termination")
	}
}
