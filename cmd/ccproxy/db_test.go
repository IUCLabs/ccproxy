package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/vault"
)

type fakeStore struct {
	pingErr error
	closed  atomic.Int32
}

func (f *fakeStore) Ping(context.Context) error { return f.pingErr }
func (f *fakeStore) Close()                     { f.closed.Add(1) }

type fakeCreds struct {
	creds vault.Credentials
	err   error
	calls atomic.Int32
}

func (f *fakeCreds) DBCredentials(context.Context) (vault.Credentials, error) {
	f.calls.Add(1)
	return f.creds, f.err
}

func vaultCreds(t *testing.T, user, password string) vault.Credentials {
	t.Helper()
	return vault.NewCredentials(user, password)
}

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestDBDSNEscapesCredentials(t *testing.T) {
	const user, password = "ccp@app", `p@ss:w/rd?#%& 'x"\`
	cfg := config.DB{Host: "db.example.com", Port: 6432, Name: "ccproxy", SSLMode: "verify-full"}
	dsn := dbDSN(cfg, vaultCreds(t, user, password))
	pc, err := pgconn.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if pc.User != user || pc.Password != password || pc.Host != "db.example.com" || pc.Port != 6432 || pc.Database != "ccproxy" {
		t.Errorf("parsed = user %q password ok %v host %q port %d db %q", pc.User, pc.Password == password, pc.Host, pc.Port, pc.Database)
	}
	if strings.Contains(dsn, password) {
		t.Error("DSN holds the password unescaped")
	}
}

func TestOpenDBAttemptRedactsPassword(t *testing.T) {
	const password = "s3cr/et@pw"
	creds := &fakeCreds{creds: vaultCreds(t, "ccproxy", password)}
	var gotDSN string
	open := func(_ context.Context, dsn string, _ *slog.Logger) (dbStore, error) {
		gotDSN = dsn
		return nil, errors.New("cannot connect with " + dsn + " or " + password)
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	o := newDBOpener(openDBAttempt(config.DB{Host: "db.example.com", Port: 5432, Name: "ccproxy", SSLMode: "require"}, creds, open, log), log)
	o.minBackoff, o.maxBackoff = time.Millisecond, time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	var n atomic.Int32
	o.sleep = func(context.Context, time.Duration) error {
		if n.Add(1) == 2 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	o.Run(ctx)
	if gotDSN == "" {
		t.Fatal("store open never called")
	}
	if creds.calls.Load() != 2 {
		t.Errorf("credential reads = %d, want one per attempt (2)", creds.calls.Load())
	}
	out := buf.String()
	if !strings.Contains(out, "database open failed") {
		t.Errorf("no failure log in %s", out)
	}
	for _, leak := range []string{password, "s3cr%2Fet%40pw", "s3cr%2Fet@pw"} {
		if strings.Contains(out, leak) {
			t.Errorf("log holds the password as %q: %s", leak, out)
		}
	}
}

func TestOpenDBAttemptCredentialError(t *testing.T) {
	creds := &fakeCreds{err: errors.New("vault down")}
	open := func(context.Context, string, *slog.Logger) (dbStore, error) {
		t.Fatal("store opened without credentials")
		return nil, nil
	}
	_, err := openDBAttempt(config.DB{Host: "h", Port: 5432, Name: "n", SSLMode: "require"}, creds, open, discardLog())(t.Context())
	if err == nil || !strings.Contains(err.Error(), "vault down") {
		t.Errorf("err = %v, want the credential error", err)
	}
}

func TestDBOpenerRetriesWithBackoff(t *testing.T) {
	s := &fakeStore{}
	var attempts int
	open := func(ctx context.Context) (dbStore, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("attempt has no deadline")
		}
		attempts++
		if attempts < 6 {
			return nil, errors.New("connection refused")
		}
		return s, nil
	}
	o := newDBOpener(open, discardLog())
	var waits []time.Duration
	o.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		if err := o.Ready(); !errors.Is(err, errDBNotOpen) {
			t.Errorf("Ready() while retrying = %v, want errDBNotOpen", err)
		}
		return nil
	}
	o.minBackoff, o.maxBackoff = time.Second, 5*time.Second
	o.Run(t.Context())

	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second, 5 * time.Second}
	if len(waits) != len(want) {
		t.Fatalf("waits = %v, want %v", waits, want)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits = %v, want %v", waits, want)
		}
	}
	if err := o.Ready(); err != nil {
		t.Errorf("Ready() after open = %v", err)
	}
	o.Close()
	if s.closed.Load() != 1 {
		t.Errorf("store closed %d times, want 1", s.closed.Load())
	}
	o.Close()
	if s.closed.Load() != 1 {
		t.Errorf("second Close closed the store again")
	}
}

func TestDBOpenerStopsOnShutdownWhileRetrying(t *testing.T) {
	var mu sync.Mutex
	attempts := 0
	open := func(context.Context) (dbStore, error) {
		mu.Lock()
		defer mu.Unlock()
		attempts++
		return nil, errors.New("connection refused")
	}
	o := newDBOpener(open, discardLog())
	o.minBackoff, o.maxBackoff = time.Hour, time.Hour
	ctx, cancel := context.WithCancel(t.Context())
	go o.Run(ctx)
	time.Sleep(10 * time.Millisecond)
	cancel()

	done := make(chan struct{})
	go func() { o.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after shutdown")
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1 (backoff not honoured)", attempts)
	}
}

func TestDBOpenerCancelsSlowAttemptOnShutdown(t *testing.T) {
	started := make(chan struct{})
	open := func(ctx context.Context) (dbStore, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	o := newDBOpener(open, discardLog())
	ctx, cancel := context.WithCancel(t.Context())
	go o.Run(ctx)
	<-started
	cancel()
	done := make(chan struct{})
	go func() { o.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after shutdown")
	}
	if err := o.Ready(); !errors.Is(err, errDBNotOpen) {
		t.Errorf("Ready() = %v, want errDBNotOpen", err)
	}
}

func TestDBOpenerReadyPing(t *testing.T) {
	s := &fakeStore{pingErr: errors.New("server closed the connection")}
	o := newDBOpener(func(context.Context) (dbStore, error) { return s, nil }, discardLog())
	o.Run(t.Context())
	if err := o.Ready(); !errors.Is(err, errDBUnreachable) {
		t.Errorf("Ready() = %v, want errDBUnreachable", err)
	}
	s.pingErr = nil
	if err := o.Ready(); err != nil {
		t.Errorf("Ready() = %v, want nil", err)
	}
	o.Close()
	if err := o.Ready(); !errors.Is(err, errDBNotOpen) {
		t.Errorf("Ready() after Close = %v, want errDBNotOpen", err)
	}
}

func TestDBOpenerReadyLogsPingStateChanges(t *testing.T) {
	const password = "s3cr/et@pw"
	s := &fakeStore{}
	creds := &fakeCreds{creds: vaultCreds(t, "ccproxy", password)}
	open := func(context.Context, string, *slog.Logger) (dbStore, error) { return s, nil }
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	o := newDBOpener(openDBAttempt(config.DB{Host: "h", Port: 5432, Name: "n", SSLMode: "require"}, creds, open, log), log)
	o.Run(t.Context())
	defer o.Close()

	s.pingErr = errors.New("ping failed for password " + password)
	for range 3 {
		if err := o.Ready(); !errors.Is(err, errDBUnreachable) {
			t.Fatalf("Ready() = %v, want errDBUnreachable", err)
		}
	}
	s.pingErr = nil
	for range 3 {
		if err := o.Ready(); err != nil {
			t.Fatalf("Ready() = %v, want nil", err)
		}
	}
	out := buf.String()
	if n := strings.Count(out, "database ping failed"); n != 1 {
		t.Errorf("ping failure logged %d times, want once: %s", n, out)
	}
	if n := strings.Count(out, "database ping recovered"); n != 1 {
		t.Errorf("ping recovery logged %d times, want once: %s", n, out)
	}
	if strings.Contains(out, password) || !strings.Contains(out, "[redacted]") {
		t.Errorf("ping failure log not redacted: %s", out)
	}
}

func TestReadiness(t *testing.T) {
	errVault := errors.New("vault not ready")
	errDB := errors.New("db not ready")
	ok := func() error { return nil }
	fail := func(err error) func() error { return func() error { return err } }
	for _, tc := range []struct {
		name      string
		keySource bool
		vault, db func() error
		want      error
	}{
		{"no key source", false, ok, ok, errNoKeySource},
		{"dev only", true, nil, nil, nil},
		{"vault ready no db", true, ok, nil, nil},
		{"vault not ready", true, fail(errVault), nil, errVault},
		{"both ready", true, ok, ok, nil},
		{"vault ready db not", true, ok, fail(errDB), errDB},
		{"db ready vault not", true, fail(errVault), ok, errVault},
		{"neither ready", true, fail(errVault), fail(errDB), errVault},
		{"no key source db not ready", false, ok, fail(errDB), errNoKeySource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := readiness(tc.keySource, tc.vault, tc.db)(); !errors.Is(got, tc.want) || (tc.want == nil) != (got == nil) {
				t.Errorf("readiness() = %v, want %v", got, tc.want)
			}
		})
	}
}
