package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
)

// DefaultOIDCAudience is the aud a caller's identity token must carry.
const DefaultOIDCAudience = "ccproxy"

// OIDC configures verification of callers' Vault identity tokens; an empty
// IssuerURL disables it.
type OIDC struct {
	IssuerURL string
	Audience  string
}

// Enabled reports whether caller identity tokens can be verified.
func (o OIDC) Enabled() bool { return o.IssuerURL != "" }

func (c *Config) loadOIDC() error {
	c.OIDC = OIDC{IssuerURL: os.Getenv("OIDC_ISSUER_URL"), Audience: getenv("OIDC_AUDIENCE", DefaultOIDCAudience)}
	if !c.OIDC.Enabled() {
		return nil
	}
	u, err := url.Parse(c.OIDC.IssuerURL)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil ||
		(u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("OIDC_ISSUER_URL: want an absolute https URL without credentials, query or fragment")
	}
	if u.Scheme == "http" && !c.Vault.AllowInsecureHTTP {
		return fmt.Errorf("OIDC_ISSUER_URL %q: must be https unless VAULT_ALLOW_INSECURE_HTTP=true", c.OIDC.IssuerURL)
	}
	return nil
}
