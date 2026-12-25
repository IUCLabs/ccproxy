// Package adminapitest serves the real ccproxy admin handler over an
// in-memory store, for tests of admin API clients in other modules.
package adminapitest

import (
	"net/http/httptest"
	"testing"

	"github.com/IUCLabs/ccproxy/adminapi"
	"github.com/IUCLabs/ccproxy/internal/admin/admintest"
)

// Token is the only bearer token the server accepts.
const Token = "adminapitest.token.signature"

// NewServer starts the admin API on a 127.0.0.1 listener with an empty
// in-memory store that enforces the real store's validation, not-found,
// conflict and cascade rules. It returns the server and a Client for it; the
// server closes when the test ends.
func NewServer(t testing.TB) (*httptest.Server, *adminapi.Client) {
	t.Helper()
	srv := httptest.NewServer(admintest.Handler(Token, admintest.NewStore()))
	t.Cleanup(srv.Close)
	return srv, &adminapi.Client{Endpoint: srv.URL, Token: Token, HTTPClient: srv.Client()}
}
