// Package server exposes ccproxy over HTTP.
package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

const shutdownTimeout = 10 * time.Second

// APIRoutes are the Anthropic API routes served by the proxy.
var APIRoutes = []string{
	"POST /v1/messages",
	"POST /v1/messages/count_tokens",
	"GET /v1/models",
}

// Handler returns the ccproxy routes, sending APIRoutes to api; any other path
// is a 404.
func Handler(api http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", ok)
	mux.HandleFunc("GET /readyz", ok)
	for _, r := range APIRoutes {
		mux.Handle(r, api)
	}
	return mux
}

func ok(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("ok\n"))
}

// Serve handles requests on ln until ctx is cancelled, then waits up to
// shutdownTimeout for in-flight requests.
func Serve(ctx context.Context, ln net.Listener, api http.Handler) error {
	return serve(ctx, ln, Handler(api))
}

func serve(ctx context.Context, ln net.Listener, h http.Handler) error {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return errors.Join(err, srv.Close())
	}
	return nil
}
