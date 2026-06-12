package storage

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	jose "github.com/go-jose/go-jose/v4"
)

// SigningKey is the RSA key the STS signs all tokens with.
// It implements op.SigningKey; its Public counterpart implements op.Key
// so the same key is published on the JWKS endpoint.
type SigningKey struct {
	id  string
	key *rsa.PrivateKey
}

func (s *SigningKey) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.RS256 }
func (s *SigningKey) Key() any                                    { return s.key }
func (s *SigningKey) ID() string                                  { return s.id }

// Public returns the JWKS view of the signing key.
func (s *SigningKey) Public() *PublicKey { return &PublicKey{s} }

type PublicKey struct {
	signing *SigningKey
}

func (p *PublicKey) ID() string                          { return p.signing.id }
func (p *PublicKey) Algorithm() jose.SignatureAlgorithm  { return jose.RS256 }
func (p *PublicKey) Use() string                         { return "sig" }
func (p *PublicKey) Key() any                            { return &p.signing.key.PublicKey }

// LoadOrGenerateKey loads an RSA private key from a PEM file, generating and
// persisting a new 2048-bit key on first use. The key id is derived from the
// public key so it stays stable across restarts.
func LoadOrGenerateKey(path string) (*SigningKey, error) {
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		key, err := parsePrivateKeyPEM(data)
		if err != nil {
			return nil, fmt.Errorf("load signing key %s: %w", path, err)
		}
		return newSigningKey(key), nil
	case errors.Is(err, os.ErrNotExist):
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("generate signing key: %w", err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("encode signing key: %w", err)
		}
		pemData := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if err := os.WriteFile(path, pemData, 0o600); err != nil {
			return nil, fmt.Errorf("write signing key %s: %w", path, err)
		}
		return newSigningKey(key), nil
	default:
		return nil, fmt.Errorf("read signing key %s: %w", path, err)
	}
}

func newSigningKey(key *rsa.PrivateKey) *SigningKey {
	return &SigningKey{id: keyID(&key.PublicKey), key: key}
}

func parsePrivateKeyPEM(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("not a PKCS#1 or PKCS#8 private key: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unsupported key type %T, need RSA", parsed)
	}
	return key, nil
}

func keyID(pub *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		// MarshalPKIXPublicKey cannot fail for a valid *rsa.PublicKey.
		panic(err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:8])
}
