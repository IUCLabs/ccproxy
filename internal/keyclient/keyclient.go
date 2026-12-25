// Package keyclient gets a ccproxy key for a pod: it logs in to Vault with
// the pod's service-account token, asks Vault for an identity token and
// exchanges that for a key.
package keyclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/IUCLabs/ccproxy/internal/exchange"
)

const (
	DefaultK8sMount  = "kubernetes"
	DefaultK8sRole   = "default"
	DefaultOIDCRole  = "ccproxy"
	DefaultTimeout   = 30 * time.Second
	ProjectedToken   = "/var/run/secrets/vault/token"
	ServiceAccount   = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	maxResponseBytes = 64 << 10
	maxErrorText     = 300
	revokeTimeout    = 5 * time.Second
)

var tokenCandidates = []string{ProjectedToken, ServiceAccount}

// Stages name the step that failed in a StageError.
const (
	StageConfig   = "config"
	StageLogin    = "vault login"
	StageIdentity = "identity token"
	StageExchange = "exchange"
)

// StageError names the failing step. Its message never holds a token or key.
type StageError struct {
	Stage string
	Err   error
}

func (e *StageError) Error() string { return e.Stage + ": " + e.Err.Error() }
func (e *StageError) Unwrap() error { return e.Err }

// Config says where to log in and which key to ask for.
type Config struct {
	VaultAddr      string
	VaultToken     string
	VaultNamespace string
	K8sMount       string
	K8sRole        string
	// TokenPath is the service-account JWT; empty tries ProjectedToken, then ServiceAccount.
	TokenPath string
	OIDCRole  string
	ProxyURL  string
	Role      string
	TTL       string
	Timeout   time.Duration
	// AllowInsecureHTTP permits an http:// VaultAddr.
	AllowInsecureHTTP bool
}

// FromEnv reads the Config from the environment.
func FromEnv(getenv func(string) string) (Config, error) {
	def := func(k, d string) string {
		if v := getenv(k); v != "" {
			return v
		}
		return d
	}
	c := Config{
		VaultAddr:      getenv("VAULT_ADDR"),
		VaultToken:     strings.TrimSpace(getenv("VAULT_TOKEN")),
		VaultNamespace: getenv("VAULT_NAMESPACE"),
		K8sMount:       def("VAULT_K8S_MOUNT", DefaultK8sMount),
		K8sRole:        def("VAULT_K8S_ROLE", DefaultK8sRole),
		TokenPath:      getenv("VAULT_K8S_TOKEN_PATH"),
		OIDCRole:       def("CCPROXY_OIDC_ROLE", DefaultOIDCRole),
		ProxyURL:       getenv("CCPROXY_URL"),
		Role:           getenv("CCPROXY_ROLE"),
		Timeout:        DefaultTimeout,
	}
	insecure, err := strconv.ParseBool(def("VAULT_ALLOW_INSECURE_HTTP", "false"))
	if err != nil {
		return Config{}, &StageError{StageConfig, errors.New("VAULT_ALLOW_INSECURE_HTTP must be true or false")}
	}
	c.AllowInsecureHTTP = insecure
	return c, nil
}

// Validate checks the Config and normalises its URLs.
func (c *Config) Validate() error {
	fail := func(format string, a ...any) error {
		return &StageError{StageConfig, fmt.Errorf(format, a...)}
	}
	v, err := baseURL(c.VaultAddr)
	if err != nil {
		return fail("VAULT_ADDR: %w", err)
	}
	if strings.HasPrefix(v, "http://") && !c.AllowInsecureHTTP {
		return fail("VAULT_ADDR must be https unless VAULT_ALLOW_INSECURE_HTTP=true")
	}
	c.VaultAddr = v
	p, err := baseURL(c.ProxyURL)
	if err != nil {
		return fail("CCPROXY_URL: %w", err)
	}
	c.ProxyURL = p
	if c.Role == "" {
		return fail("no role: set --role or CCPROXY_ROLE")
	}
	for name, s := range map[string]string{"VAULT_K8S_MOUNT": c.K8sMount, "CCPROXY_OIDC_ROLE": c.OIDCRole} {
		if !validPath(s) {
			return fail("%s %q is not a valid Vault path", name, s)
		}
	}
	if c.TTL != "" {
		if d, err := time.ParseDuration(c.TTL); err != nil || d < time.Second {
			return fail("--ttl %q: want a duration of at least 1s, such as 24h", c.TTL)
		}
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	return nil
}

func baseURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("not set")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("want an http or https URL without credentials, query or fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func validPath(p string) bool {
	if p == "" || strings.ContainsAny(p, "?#%\\") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// Client fetches keys. Vault and the proxy get separate HTTP clients so a
// private VAULT_CACERT does not replace the proxy's trust roots.
type Client struct {
	Vault *http.Client
	Proxy *http.Client
}

// Fetch runs login, identity token and exchange within cfg.Timeout. cfg must
// have passed Validate.
func (c *Client) Fetch(ctx context.Context, cfg Config) (exchange.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	r := &run{c: c, cfg: cfg}
	token := cfg.VaultToken
	loggedIn := false
	if token == "" {
		t, err := r.login(ctx)
		if err != nil {
			return exchange.Response{}, &StageError{StageLogin, err}
		}
		token, loggedIn = t, true
	}
	r.secrets = append(r.secrets, token)
	jwt, err := r.identityToken(ctx, token)
	if loggedIn {
		rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), revokeTimeout)
		_ = r.vault(rctx, http.MethodPost, "auth/token/revoke-self", token, nil, &struct{}{})
		rcancel()
	}
	if err != nil {
		return exchange.Response{}, &StageError{StageIdentity, err}
	}
	r.secrets = append(r.secrets, jwt)
	key, err := r.exchange(ctx, jwt)
	if err != nil {
		return exchange.Response{}, &StageError{StageExchange, err}
	}
	return key, nil
}

type run struct {
	c       *Client
	cfg     Config
	secrets []string
}

func (r *run) tokenPath() (string, error) {
	if r.cfg.TokenPath != "" {
		return r.cfg.TokenPath, nil
	}
	for _, p := range tokenCandidates {
		_, err := os.Stat(p)
		if err == nil {
			return p, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("service-account token %s: %w", p, errors.Unwrap(err))
		}
	}
	return "", fmt.Errorf("no service-account token at %s; set VAULT_K8S_TOKEN_PATH or VAULT_TOKEN", strings.Join(tokenCandidates, " or "))
}

func (r *run) login(ctx context.Context) (string, error) {
	path, err := r.tokenPath()
	if err != nil {
		return "", err
	}
	raw, err := readSmall(path)
	if err != nil {
		return "", fmt.Errorf("read service-account token %s: %w", path, err)
	}
	sa := strings.TrimSpace(string(raw))
	if sa == "" {
		return "", fmt.Errorf("service-account token at %s is empty", path)
	}
	r.secrets = append(r.secrets, sa)
	body, _ := json.Marshal(map[string]string{"role": r.cfg.K8sRole, "jwt": sa})
	var out struct {
		Auth *struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := r.vault(ctx, http.MethodPost, "auth/"+r.cfg.K8sMount+"/login", "", body, &out); err != nil {
		return "", err
	}
	if out.Auth == nil || out.Auth.ClientToken == "" {
		return "", errors.New("response has no client token")
	}
	return out.Auth.ClientToken, nil
}

func (r *run) identityToken(ctx context.Context, token string) (string, error) {
	var out struct {
		Data *struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := r.vault(ctx, http.MethodGet, "identity/oidc/token/"+r.cfg.OIDCRole, token, nil, &out); err != nil {
		return "", err
	}
	if out.Data == nil || out.Data.Token == "" {
		return "", errors.New("response has no token")
	}
	return out.Data.Token, nil
}

func (r *run) vault(ctx context.Context, method, path, token string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, r.cfg.VaultAddr+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return errors.New("build request")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if r.cfg.VaultNamespace != "" {
		req.Header.Set("X-Vault-Namespace", r.cfg.VaultNamespace)
	}
	req.Header.Set("X-Vault-Request", "true")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return r.do(r.c.Vault, req, out, func(raw []byte) string {
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(raw, &e)
		return strings.Join(e.Errors, "; ")
	})
}

func (r *run) exchange(ctx context.Context, jwt string) (exchange.Response, error) {
	body, _ := json.Marshal(exchange.Request{Role: r.cfg.Role, TTL: r.cfg.TTL})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.ProxyURL+"/ccproxy/v1/keys", bytes.NewReader(body))
	if err != nil {
		return exchange.Response{}, errors.New("build request")
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Content-Type", "application/json")
	var out exchange.Response
	err = r.do(r.c.Proxy, req, &out, func(raw []byte) string {
		var e struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return e.Error.Message
	})
	if err != nil {
		return exchange.Response{}, err
	}
	if out.Key == "" || out.ExpiresAt.IsZero() {
		return exchange.Response{}, errors.New("response has no key or expiry")
	}
	return out, nil
}

// do sends req and decodes a 2xx body into out. Transport errors drop the
// URL; error bodies are reduced to their message with every secret redacted.
func (r *run) do(hc *http.Client, req *http.Request, out any, message func([]byte) string) error {
	resp, err := hc.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return errors.New("timed out")
		}
		if ue, ok := errors.AsType[*url.Error](err); ok {
			return fmt.Errorf("%s %s: %s", req.Method, req.URL.Host, r.redact(ue.Err.Error()))
		}
		return errors.New("request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("HTTP %d: read body: %s", resp.StatusCode, r.redact(err.Error()))
	}
	if len(raw) > maxResponseBytes {
		return fmt.Errorf("HTTP %d: response larger than %d bytes", resp.StatusCode, maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if msg := r.redact(message(raw)); msg != "" {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
		}
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("HTTP %d: malformed response", resp.StatusCode)
	}
	return nil
}

func (r *run) redact(s string) string {
	for _, sec := range r.secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[redacted]")
		}
	}
	if len(s) > maxErrorText {
		s = s[:maxErrorText] + "..."
	}
	return s
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.Unwrap(err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxResponseBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxResponseBytes)
	}
	return raw, nil
}
