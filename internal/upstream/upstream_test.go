package upstream

import (
	"testing"

	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestMapUser(t *testing.T) {
	claims := &oidc.IDTokenClaims{
		TokenClaims: oidc.TokenClaims{
			Issuer:  "https://idp.example.com",
			Subject: "upstream-sub-42",
		},
		UserInfoProfile: oidc.UserInfoProfile{
			Name:              "Ada Lovelace",
			GivenName:         "Ada",
			FamilyName:        "Lovelace",
			PreferredUsername: "ada",
		},
		UserInfoEmail: oidc.UserInfoEmail{
			Email:         "ada@example.com",
			EmailVerified: true,
		},
	}

	user := MapUser(claims)
	if user.ID != "https://idp.example.com#upstream-sub-42" {
		t.Errorf("ID = %q, want issuer-namespaced subject", user.ID)
	}
	if user.Email != "ada@example.com" || !user.EmailVerified {
		t.Errorf("email = %q verified=%v", user.Email, user.EmailVerified)
	}
	if user.Name != "Ada Lovelace" || user.GivenName != "Ada" || user.FamilyName != "Lovelace" {
		t.Errorf("name claims not mapped: %+v", user)
	}
	if user.PreferredUsername != "ada" {
		t.Errorf("PreferredUsername = %q", user.PreferredUsername)
	}
}

func TestMapUserMinimalClaims(t *testing.T) {
	claims := &oidc.IDTokenClaims{
		TokenClaims: oidc.TokenClaims{
			Issuer:  "https://idp.example.com",
			Subject: "bare-sub",
		},
	}
	user := MapUser(claims)
	if user.ID != "https://idp.example.com#bare-sub" {
		t.Errorf("ID = %q", user.ID)
	}
	if user.Email != "" || user.Name != "" || user.EmailVerified {
		t.Errorf("optional claims should be empty: %+v", user)
	}
}
