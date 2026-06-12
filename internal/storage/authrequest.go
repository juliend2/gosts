package storage

import (
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// AuthRequest is the in-memory representation of a pending authorization
// code flow request. It implements op.AuthRequest.
type AuthRequest struct {
	ID            string
	CreationDate  time.Time
	ClientID      string
	RedirectURI   string
	TransferState string
	Nonce         string
	Scopes        []string
	Audience      []string
	ResponseType  oidc.ResponseType
	ResponseMode  oidc.ResponseMode
	CodeChallenge *oidc.CodeChallenge

	// UserID, done and authTime are set once the upstream login completed.
	UserID   string
	done     bool
	authTime time.Time
}

var _ op.AuthRequest = &AuthRequest{}

func newAuthRequest(req *oidc.AuthRequest, id string, audience []string, now time.Time) *AuthRequest {
	var challenge *oidc.CodeChallenge
	if req.CodeChallenge != "" {
		method := oidc.CodeChallengeMethodPlain
		if req.CodeChallengeMethod == oidc.CodeChallengeMethodS256 {
			method = oidc.CodeChallengeMethodS256
		}
		challenge = &oidc.CodeChallenge{Challenge: req.CodeChallenge, Method: method}
	}
	return &AuthRequest{
		ID:            id,
		CreationDate:  now,
		ClientID:      req.ClientID,
		RedirectURI:   req.RedirectURI,
		TransferState: req.State,
		Nonce:         req.Nonce,
		Scopes:        req.Scopes,
		Audience:      audience,
		ResponseType:  req.ResponseType,
		ResponseMode:  req.ResponseMode,
		CodeChallenge: challenge,
	}
}

func (a *AuthRequest) GetID() string                      { return a.ID }
func (a *AuthRequest) GetACR() string                     { return "" }
func (a *AuthRequest) GetAudience() []string              { return a.Audience }
func (a *AuthRequest) GetAuthTime() time.Time             { return a.authTime }
func (a *AuthRequest) GetClientID() string                { return a.ClientID }
func (a *AuthRequest) GetCodeChallenge() *oidc.CodeChallenge { return a.CodeChallenge }
func (a *AuthRequest) GetNonce() string                   { return a.Nonce }
func (a *AuthRequest) GetRedirectURI() string             { return a.RedirectURI }
func (a *AuthRequest) GetResponseType() oidc.ResponseType { return a.ResponseType }
func (a *AuthRequest) GetResponseMode() oidc.ResponseMode { return a.ResponseMode }
func (a *AuthRequest) GetScopes() []string                { return a.Scopes }
func (a *AuthRequest) GetState() string                   { return a.TransferState }
func (a *AuthRequest) GetSubject() string                 { return a.UserID }
func (a *AuthRequest) Done() bool                         { return a.done }

// GetAMR reports how the user authenticated; logins are always brokered
// to the external identity provider.
func (a *AuthRequest) GetAMR() []string {
	if a.done {
		return []string{"ext"}
	}
	return nil
}
