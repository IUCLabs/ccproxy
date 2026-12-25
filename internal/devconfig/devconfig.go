// Package devconfig provides a file-based key check and token source for
// development: one subscription and a list of hashed virtual keys.
package devconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/IUCLabs/ccproxy/internal/proxy"
)

// File is the on-disk JSON format.
type File struct {
	Subscription struct {
		Name string `json:"name"`
		// OAuthToken must be omitted when setup-tokens come from Vault.
		OAuthToken string `json:"oauth_token"`
	} `json:"subscription"`
	// KeySHA256 lists the hex SHA-256 of each accepted virtual key.
	KeySHA256 []string `json:"key_sha256"`
}

// DevAlias is the alias of the dev config's subscription.
const DevAlias = "dev"

// Static accepts a fixed set of keys for a single subscription. The zero
// value, used when no config file is set, rejects every key and has no token.
type Static struct {
	subscription string
	token        string
	hashes       map[[sha256.Size]byte]bool
}

// Load reads and validates a dev config file.
func Load(path string) (*Static, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: unexpected content after the JSON object", path)
	}
	s, err := New(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// New validates f and returns the Static it describes.
func New(f File) (*Static, error) {
	if f.Subscription.Name == "" {
		return nil, errors.New("subscription.name is required")
	}
	if len(f.KeySHA256) == 0 {
		return nil, errors.New("key_sha256 needs at least one entry")
	}
	s := &Static{
		subscription: f.Subscription.Name,
		token:        f.Subscription.OAuthToken,
		hashes:       make(map[[sha256.Size]byte]bool, len(f.KeySHA256)),
	}
	for i, h := range f.KeySHA256 {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("key_sha256[%d]: want %d hex characters", i, hex.EncodedLen(sha256.Size))
		}
		s.hashes[[sha256.Size]byte(b)] = true
	}
	return s, nil
}

// Authenticate implements proxy.Authenticator.
func (s *Static) Authenticate(_ context.Context, key string) (proxy.Principal, error) {
	if !s.hashes[sha256.Sum256([]byte(key))] {
		return proxy.Principal{}, proxy.ErrInvalidKey
	}
	return proxy.Principal{Subscriptions: []proxy.Subscription{{Alias: DevAlias, Name: s.subscription}}, Role: DevAlias, ClientName: DevAlias}, nil
}

// HasToken reports whether the file carries the subscription's oauth_token.
func (s *Static) HasToken() bool { return s.token != "" }

// Token implements proxy.TokenSource.
func (s *Static) Token(_ context.Context, subscription string) (string, error) {
	if s.token == "" || subscription != s.subscription {
		return "", errors.New("unknown subscription")
	}
	return s.token, nil
}
