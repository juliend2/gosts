package storage

import (
	"crypto/rsa"
	"os"
	"path/filepath"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

func TestLoadOrGenerateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sts_rsa.pem")

	key1, err := LoadOrGenerateKey(path)
	if err != nil {
		t.Fatalf("LoadOrGenerateKey() generate error = %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("key file was not written: %v", err)
	}
	if key1.ID() == "" {
		t.Error("key id is empty")
	}
	if key1.SignatureAlgorithm() != jose.RS256 {
		t.Errorf("algorithm = %v, want RS256", key1.SignatureAlgorithm())
	}

	key2, err := LoadOrGenerateKey(path)
	if err != nil {
		t.Fatalf("LoadOrGenerateKey() load error = %v", err)
	}
	if key1.ID() != key2.ID() {
		t.Errorf("key id changed across restarts: %q vs %q", key1.ID(), key2.ID())
	}
	priv1 := key1.Key().(*rsa.PrivateKey)
	priv2 := key2.Key().(*rsa.PrivateKey)
	if priv1.N.Cmp(priv2.N) != 0 {
		t.Error("loaded key differs from generated key")
	}
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sts_rsa.pem")
	key, err := LoadOrGenerateKey(path)
	if err != nil {
		t.Fatalf("LoadOrGenerateKey() error = %v", err)
	}

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: key.SignatureAlgorithm(),
		Key:       key.Key(),
	}, nil)
	if err != nil {
		t.Fatalf("NewSigner() error = %v", err)
	}
	jws, err := signer.Sign([]byte(`{"hello":"world"}`))
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	serialized, err := jws.CompactSerialize()
	if err != nil {
		t.Fatalf("CompactSerialize() error = %v", err)
	}

	parsed, err := jose.ParseSigned(serialized, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("ParseSigned() error = %v", err)
	}
	pub := key.Public()
	payload, err := parsed.Verify(pub.Key())
	if err != nil {
		t.Fatalf("Verify() with public key error = %v", err)
	}
	if string(payload) != `{"hello":"world"}` {
		t.Errorf("payload = %s", payload)
	}
	if pub.ID() != key.ID() || pub.Use() != "sig" {
		t.Errorf("public key metadata: id=%q use=%q", pub.ID(), pub.Use())
	}
}

func TestLoadKeyRejectsGarbage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sts_rsa.pem")
	if err := os.WriteFile(path, []byte("not a pem file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrGenerateKey(path); err == nil {
		t.Fatal("LoadOrGenerateKey() succeeded on garbage input, want error")
	}
}
