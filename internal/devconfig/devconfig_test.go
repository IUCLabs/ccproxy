package devconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IUCLabs/ccproxy/internal/proxy"
)

const key = "sk-ccp-dev-key"

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func write(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dev.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadAuthenticatesAndReturnsToken(t *testing.T) {
	s, err := Load(write(t, `{
		"subscription": {"name": "user@example.com", "oauth_token": "sk-ant-oat01-x"},
		"key_sha256": ["`+hash(key)+`"]
	}`))
	if err != nil {
		t.Fatal(err)
	}

	p, err := s.Authenticate(t.Context(), key)
	if err != nil || len(p.Subscriptions) != 1 || p.Subscriptions[0] != (proxy.Subscription{Alias: DevAlias, Name: "user@example.com"}) {
		t.Fatalf("Authenticate = %+v, %v", p, err)
	}
	if _, err := s.Authenticate(t.Context(), key+"x"); !errors.Is(err, proxy.ErrInvalidKey) {
		t.Errorf("wrong key: err = %v, want ErrInvalidKey", err)
	}
	if tok, err := s.Token(t.Context(), p.Subscriptions[0].Name); err != nil || tok != "sk-ant-oat01-x" {
		t.Errorf("Token = %q, %v", tok, err)
	}
	if _, err := s.Token(t.Context(), "other@example.com"); err == nil {
		t.Error("Token succeeded for an unknown subscription")
	}
}

func TestZeroValueRejectsEverything(t *testing.T) {
	var s Static
	if _, err := s.Authenticate(t.Context(), ""); !errors.Is(err, proxy.ErrInvalidKey) {
		t.Errorf("Authenticate err = %v, want ErrInvalidKey", err)
	}
	if _, err := s.Token(t.Context(), ""); err == nil {
		t.Error("Token succeeded on the zero value")
	}
}

func TestLoadRejectsInvalidFiles(t *testing.T) {
	good := hash(key)
	for _, tc := range []struct{ name, content, want string }{
		{"not json", `{`, "unexpected EOF"},
		{"second object", `{"subscription":{"name":"a","oauth_token":"t"},"key_sha256":["` + good + `"]}{}`, "after the JSON object"},
		{"trailing garbage", `{"subscription":{"name":"a","oauth_token":"t"},"key_sha256":["` + good + `"]} x`, "after the JSON object"},
		{"trailing comma", `{"subscription":{"name":"a","oauth_token":"t"},"key_sha256":["` + good + `"]},`, "after the JSON object"},
		{"unknown field", `{"subscription":{"name":"a","oauth_token":"t"},"key_sha256":["` + good + `"],"keys":[]}`, "unknown field"},
		{"no name", `{"subscription":{"oauth_token":"t"},"key_sha256":["` + good + `"]}`, "required"},
		{"no keys", `{"subscription":{"name":"a","oauth_token":"t"}}`, "at least one"},
		{"not hex", `{"subscription":{"name":"a","oauth_token":"t"},"key_sha256":["` + strings.Repeat("z", 64) + `"]}`, "key_sha256[0]"},
		{"short hash", `{"subscription":{"name":"a","oauth_token":"t"},"key_sha256":["abcd"]}`, "key_sha256[0]"},
		{"long hash", `{"subscription":{"name":"a","oauth_token":"t"},"key_sha256":["` + good + `00"]}`, "key_sha256[0]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, tc.content))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestLoadWithoutTokenAuthenticatesOnly(t *testing.T) {
	s, err := Load(write(t, `{"subscription":{"name":"user@example.com"},"key_sha256":["`+hash(key)+`"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.HasToken() {
		t.Error("HasToken() = true without oauth_token")
	}
	if p, err := s.Authenticate(t.Context(), key); err != nil || len(p.Subscriptions) != 1 || p.Subscriptions[0].Name != "user@example.com" {
		t.Errorf("Authenticate = %+v, %v", p, err)
	}
	if _, err := s.Token(t.Context(), "user@example.com"); err == nil {
		t.Error("Token succeeded without oauth_token")
	}
}

func TestLoadAllowsTrailingWhitespace(t *testing.T) {
	if _, err := Load(write(t, `{"subscription":{"name":"a","oauth_token":"t"},"key_sha256":["`+hash(key)+`"]}`+"\n\t \n")); err != nil {
		t.Fatal(err)
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "absent.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("err = %v, want ErrNotExist", err)
	}
}
