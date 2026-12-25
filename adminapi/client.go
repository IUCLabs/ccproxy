package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// MaxResponseBytes bounds a response body the client reads.
const MaxResponseBytes = 8 << 20

// Client calls the admin API. Endpoint is the server's base URL, such as
// https://ccproxy.example.com: it must use https, or http only to a loopback
// host, and carry no query, fragment or userinfo. Token is a Vault identity
// token for the admin audience. A nil HTTPClient means http.DefaultClient.
// Redirects are not followed: a 3xx response is returned as an *APIError.
type Client struct {
	Endpoint   string
	Token      string
	HTTPClient *http.Client
}

// APIError is a non-2xx response. Type and Message come from the Error body,
// or are empty and the status text when the body is not one.
type APIError struct {
	Status  int
	Type    string
	Message string
}

func (e *APIError) Error() string {
	if e.Type == "" {
		return fmt.Sprintf("ccproxy admin API: HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("ccproxy admin API: HTTP %d %s: %s", e.Status, e.Type, e.Message)
}

// IsNotFound reports whether err is the server's 404 not_found_error.
func IsNotFound(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == http.StatusNotFound && e.Type == "not_found_error"
}

// segment escapes one path segment, rejecting those that change the route.
func segment(kind, v string) (string, error) {
	if v == "" || v == "." || v == ".." {
		return "", fmt.Errorf("ccproxy admin API: %s must not be empty, \".\" or \"..\"", kind)
	}
	return url.PathEscape(v), nil
}

// KeyFilter selects keys for ListKeys. Zero fields do not filter; a zero
// Limit takes the server's default.
type KeyFilter struct {
	Role    string
	Subject string
	Active  *bool
	Limit   int
}

func (f KeyFilter) query() url.Values {
	q := url.Values{}
	if f.Role != "" {
		q.Set("role", f.Role)
	}
	if f.Subject != "" {
		q.Set("subject", f.Subject)
	}
	if f.Active != nil {
		q.Set("active", strconv.FormatBool(*f.Active))
	}
	if f.Limit > 0 {
		q.Set("limit", strconv.Itoa(f.Limit))
	}
	return q
}

// ListSubscriptions returns every subscription.
func (c *Client) ListSubscriptions(ctx context.Context) ([]Subscription, error) {
	var out SubscriptionList
	if err := c.do(ctx, http.MethodGet, "/subscriptions", nil, nil, &out); err != nil {
		return nil, err
	}
	return out.Subscriptions, nil
}

// GetSubscription returns the subscription with alias.
func (c *Client) GetSubscription(ctx context.Context, alias string) (Subscription, error) {
	var out Subscription
	seg, err := segment("alias", alias)
	if err != nil {
		return out, err
	}
	err = c.do(ctx, http.MethodGet, "/subscriptions/"+seg, nil, nil, &out)
	return out, err
}

// PutSubscription creates or replaces the subscription with alias.
func (c *Client) PutSubscription(ctx context.Context, alias string, req PutSubscriptionRequest) (Subscription, error) {
	var out Subscription
	seg, err := segment("alias", alias)
	if err != nil {
		return out, err
	}
	err = c.do(ctx, http.MethodPut, "/subscriptions/"+seg, nil, req, &out)
	return out, err
}

// DeleteSubscription deletes the subscription with alias.
func (c *Client) DeleteSubscription(ctx context.Context, alias string) error {
	seg, err := segment("alias", alias)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodDelete, "/subscriptions/"+seg, nil, nil, nil)
}

// ListRoles returns every role.
func (c *Client) ListRoles(ctx context.Context) ([]Role, error) {
	var out RoleList
	if err := c.do(ctx, http.MethodGet, "/roles", nil, nil, &out); err != nil {
		return nil, err
	}
	return out.Roles, nil
}

// GetRole returns the role called name.
func (c *Client) GetRole(ctx context.Context, name string) (Role, error) {
	var out Role
	seg, err := segment("name", name)
	if err != nil {
		return out, err
	}
	err = c.do(ctx, http.MethodGet, "/roles/"+seg, nil, nil, &out)
	return out, err
}

// PutRole creates or replaces the role called name.
func (c *Client) PutRole(ctx context.Context, name string, req PutRoleRequest) (Role, error) {
	var out Role
	seg, err := segment("name", name)
	if err != nil {
		return out, err
	}
	err = c.do(ctx, http.MethodPut, "/roles/"+seg, nil, req, &out)
	return out, err
}

// DeleteRole deletes the role called name.
func (c *Client) DeleteRole(ctx context.Context, name string) error {
	seg, err := segment("name", name)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodDelete, "/roles/"+seg, nil, nil, nil)
}

// ListKeys returns the keys matching f, newest first.
func (c *Client) ListKeys(ctx context.Context, f KeyFilter) (KeyList, error) {
	var out KeyList
	err := c.do(ctx, http.MethodGet, "/keys", f.query(), nil, &out)
	return out, err
}

// RevokeKey revokes the key with id and returns its record. Revoking a
// revoked key succeeds and leaves it unchanged.
func (c *Client) RevokeKey(ctx context.Context, id string) (Key, error) {
	var out Key
	seg, err := segment("id", id)
	if err != nil {
		return out, err
	}
	err = c.do(ctx, http.MethodDelete, "/keys/"+seg, nil, nil, &out)
	return out, err
}

// RevokeKeys revokes every unrevoked key matching req.
func (c *Client) RevokeKeys(ctx context.Context, req RevokeKeysRequest) (RevokeKeysResponse, error) {
	var out RevokeKeysResponse
	err := c.do(ctx, http.MethodPost, "/keys/revoke", nil, req, &out)
	return out, err
}

// ValidateEndpoint reports whether endpoint is a base URL the Client accepts:
// https, or http only to a loopback host, with no query, fragment or userinfo.
func ValidateEndpoint(endpoint string) error {
	_, err := parseEndpoint(endpoint)
	return err
}

func parseEndpoint(endpoint string) (*url.URL, error) {
	base, err := url.Parse(strings.TrimRight(endpoint, "/"))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" ||
		base.RawQuery != "" || base.ForceQuery || base.Fragment != "" {
		return nil, errors.New("ccproxy admin API: endpoint must be an http or https URL without query or fragment")
	}
	if base.User != nil {
		return nil, errors.New("ccproxy admin API: endpoint must not contain userinfo")
	}
	if base.Scheme == "http" && !loopback(base.Hostname()) {
		return nil, errors.New("ccproxy admin API: endpoint must use https unless it is a loopback host")
	}
	return base, nil
}

func (c *Client) do(ctx context.Context, method, path string, q url.Values, in, out any) error {
	base, err := parseEndpoint(c.Endpoint)
	if err != nil {
		return err
	}
	u := base.String() + "/ccproxy/v1" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("ccproxy admin API: encode request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return fmt.Errorf("ccproxy admin API: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := *http.DefaultClient
	if c.HTTPClient != nil {
		hc = *c.HTTPClient
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("ccproxy admin API: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("ccproxy admin API: read response: %w", err)
	}
	if len(raw) > MaxResponseBytes {
		return fmt.Errorf("ccproxy admin API: response exceeds %d bytes", MaxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return apiError(resp.StatusCode, raw)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("ccproxy admin API: decode response: %w", err)
	}
	return nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func apiError(status int, raw []byte) *APIError {
	var e Error
	if json.Unmarshal(raw, &e) == nil && e.Error.Message != "" {
		return &APIError{Status: status, Type: e.Error.Type, Message: e.Error.Message}
	}
	return &APIError{Status: status, Message: http.StatusText(status)}
}
