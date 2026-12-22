// Package server exposes ccproxy over HTTP.
package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/IUCLabs/ccproxy/internal/config"
)

// APIRoutes are the Anthropic API routes served by the proxy.
var APIRoutes = []string{
	"POST /v1/messages",
	"POST /v1/messages/count_tokens",
	"GET /v1/models",
}

// KeysRoute is the key exchange route.
const KeysRoute = "POST /ccproxy/v1/keys"

// Options configures Serve.
type Options struct {
	// DrainTimeout bounds how long shutdown waits for requests in flight; <= 0 means config.DefaultDrainTimeout.
	DrainTimeout time.Duration
	// Ready reports an error while the server cannot serve API requests; nil
	// means always ready.
	Ready func() error
	// Keys, if set, serves KeysRoute; otherwise it is a 404.
	Keys http.Handler
}

// Handler returns the ccproxy routes, sending APIRoutes to api and, if keys is
// set, KeysRoute to keys; any other path is a 404. /readyz answers 503 while
// ready returns an error.
func Handler(api http.Handler, ready func() error, keys http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if ready != nil {
			if err := ready(); err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	for _, r := range APIRoutes {
		mux.Handle(r, api)
	}
	if keys != nil {
		mux.Handle(KeysRoute, keys)
	}
	return mux
}

// Serve handles requests on ln until ctx is cancelled, then waits up to
// opts.DrainTimeout for in-flight requests.
func Serve(ctx context.Context, ln net.Listener, api http.Handler, opts Options) error {
	drain := opts.DrainTimeout
	if drain <= 0 {
		drain = config.DefaultDrainTimeout
	}
	return serve(ctx, ln, Handler(api, opts.Ready, opts.Keys), drain)
}

func serve(ctx context.Context, ln net.Listener, h http.Handler, drain time.Duration) error {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drain)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return errors.Join(err, srv.Close())
	}
	return nil
}
