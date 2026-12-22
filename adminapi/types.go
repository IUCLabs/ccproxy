// Package adminapi holds the JSON wire types of ccproxy's admin API, served
// under /ccproxy/v1. Durations are whole seconds and arrays are never null.
package adminapi

import "time"

// Subscription is one upstream subscription, addressed by its immutable
// Alias. Name is the mutable key of its OAuth token in Vault.
type Subscription struct {
	Alias          string     `json:"alias"`
	Name           string     `json:"name"`
	Enabled        bool       `json:"enabled"`
	TokenExpiresAt *time.Time `json:"token_expires_at"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// PutSubscriptionRequest is the body of PUT /ccproxy/v1/subscriptions/{alias}.
// Alias may be omitted; if set it must equal the path. Enabled defaults to
// true.
type PutSubscriptionRequest struct {
	Alias          string     `json:"alias,omitempty"`
	Name           string     `json:"name"`
	Enabled        *bool      `json:"enabled,omitempty"`
	TokenExpiresAt *time.Time `json:"token_expires_at,omitempty"`
}

// SubscriptionList is the body of GET /ccproxy/v1/subscriptions.
type SubscriptionList struct {
	Subscriptions []Subscription `json:"subscriptions"`
}

// Role grants callers matching its bindings keys that use its subscriptions.
type Role struct {
	Name                 string    `json:"name"`
	Subscriptions        []string  `json:"subscriptions"`
	TTLSeconds           int64     `json:"ttl_seconds"`
	MaxTTLSeconds        int64     `json:"max_ttl_seconds"`
	MaxKeysPerClient     int       `json:"max_keys_per_client"`
	BoundServiceAccounts []string  `json:"bound_service_accounts"`
	BoundGroups          []string  `json:"bound_groups"`
	BoundEntities        []string  `json:"bound_entities"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// PutRoleRequest is the body of PUT /ccproxy/v1/roles/{name}. Name may be
// omitted; if set it must equal the path. TTLSeconds and MaxTTLSeconds are
// required.
type PutRoleRequest struct {
	Name                 string   `json:"name,omitempty"`
	Subscriptions        []string `json:"subscriptions,omitempty"`
	TTLSeconds           *int64   `json:"ttl_seconds,omitempty"`
	MaxTTLSeconds        *int64   `json:"max_ttl_seconds,omitempty"`
	MaxKeysPerClient     int      `json:"max_keys_per_client,omitempty"`
	BoundServiceAccounts []string `json:"bound_service_accounts,omitempty"`
	BoundGroups          []string `json:"bound_groups,omitempty"`
	BoundEntities        []string `json:"bound_entities,omitempty"`
}

// RoleList is the body of GET /ccproxy/v1/roles.
type RoleList struct {
	Roles []Role `json:"roles"`
}

// Error is the body of every error response.
type Error struct {
	Type  string      `json:"type"`
	Error ErrorDetail `json:"error"`
}

// ErrorDetail describes an error.
type ErrorDetail struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}
