package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// MaxResponseBytes bounds a response body the client reads.
const MaxResponseBytes = 8 << 20

// Client calls the admin API. Endpoint is the server's base URL, such as
// https://ccproxy.example.com; Token is a Vault identity token for the admin
// audience. A nil HTTPClient means http.DefaultClient.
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

// IsNotFound reports whether err is an APIError with status 404.
func IsNotFound(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == http.StatusNotFound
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
	err := c.do(ctx, http.MethodGet, "/subscriptions/"+url.PathEscape(alias), nil, nil, &out)
	return out, err
}

// PutSubscription creates or replaces the subscription with alias.
func (c *Client) PutSubscription(ctx context.Context, alias string, req PutSubscriptionRequest) (Subscription, error) {
	var out Subscription
	err := c.do(ctx, http.MethodPut, "/subscriptions/"+url.PathEscape(alias), nil, req, &out)
	return out, err
}

// DeleteSubscription deletes the subscription with alias.
func (c *Client) DeleteSubscription(ctx context.Context, alias string) error {
	return c.do(ctx, http.MethodDelete, "/subscriptions/"+url.PathEscape(alias), nil, nil, nil)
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
	err := c.do(ctx, http.MethodGet, "/roles/"+url.PathEscape(name), nil, nil, &out)
	return out, err
}

// PutRole creates or replaces the role called name.
func (c *Client) PutRole(ctx context.Context, name string, req PutRoleRequest) (Role, error) {
	var out Role
	err := c.do(ctx, http.MethodPut, "/roles/"+url.PathEscape(name), nil, req, &out)
	return out, err
}

// DeleteRole deletes the role called name.
func (c *Client) DeleteRole(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, "/roles/"+url.PathEscape(name), nil, nil, nil)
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
	err := c.do(ctx, http.MethodDelete, "/keys/"+url.PathEscape(id), nil, nil, &out)
	return out, err
}

// RevokeKeys revokes every unrevoked key matching req.
func (c *Client) RevokeKeys(ctx context.Context, req RevokeKeysRequest) (RevokeKeysResponse, error) {
	var out RevokeKeysResponse
	err := c.do(ctx, http.MethodPost, "/keys/revoke", nil, req, &out)
	return out, err
}

func (c *Client) do(ctx context.Context, method, path string, q url.Values, in, out any) error {
	base, err := url.Parse(strings.TrimRight(c.Endpoint, "/"))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return errors.New("ccproxy admin API: endpoint must be an http or https URL")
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
	hc := c.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("ccproxy admin API: %w", err)
	}
	defer resp.Body.Close()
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

func apiError(status int, raw []byte) *APIError {
	var e Error
	if json.Unmarshal(raw, &e) == nil && e.Error.Message != "" {
		return &APIError{Status: status, Type: e.Error.Type, Message: e.Error.Message}
	}
	return &APIError{Status: status, Message: http.StatusText(status)}
}
