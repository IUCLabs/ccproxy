package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/store"
	"github.com/IUCLabs/ccproxy/internal/vault"
)

type fakeStore struct {
	pingErr   error
	lookupErr error
	// onLookup runs inside LookupKey, before it returns.
	onLookup func()
	lookups  atomic.Int32
	closed   atomic.Int32
}

func (f *fakeStore) Ping(context.Context) error { return f.pingErr }
func (f *fakeStore) Close()                     { f.closed.Add(1) }

func (f *fakeStore) LookupKey(context.Context, []byte) (store.Key, error) {
	f.lookups.Add(1)
	if f.onLookup != nil {
		f.onLookup()
	}
	return store.Key{Role: "agents"}, f.lookupErr
}

func (f *fakeStore) GetRole(context.Context, string) (store.Role, error) {
	return store.Role{Name: "agents"}, f.lookupErr
}

func (f *fakeStore) GetSubscription(_ context.Context, alias string) (store.Subscription, error) {
	return store.Subscription{Alias: alias, Enabled: true}, f.lookupErr
}

func (f *fakeStore) CreateKey(_ context.Context, n store.NewKey) (store.Key, error) {
	return store.Key{ID: "key-1", Role: n.Role, Subject: n.Subject, ExpiresAt: n.ExpiresAt}, f.lookupErr
}

type fakeCreds struct {
	creds     vault.Credentials
	err       error
	calls     atomic.Int32
	refreshes atomic.Int32
}

func (f *fakeCreds) DBCredentials(context.Context) (vault.Credentials, error) {
	f.calls.Add(1)
	return f.creds, f.err
}

func (f *fakeCreds) RefreshDBCredentials(context.Context) (vault.Credentials, error) {
	f.refreshes.Add(1)
	return f.creds, f.err
}

// runToOpen runs o until the store is open; the first watch tick stops it.
func runToOpen(t *testing.T, o *dbOpener) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	retry := o.sleep
	o.watchInterval = 1000 * time.Hour
	o.sleep = func(ctx context.Context, d time.Duration) error {
		if d == o.watchInterval {
			cancel()
			return context.Canceled
		}
		return retry(ctx, d)
	}
	o.Run(ctx)
}

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestDBDSNEscapesCredentials(t *testing.T) {
	const user, password = "ccp@app", `p@ss:w/rd?#%& 'x"\`
	cfg := config.DB{Host: "db.example.com", Port: 6432, Name: "ccproxy", SSLMode: "verify-full"}
	dsn := dbDSN(cfg, vault.NewCredentials(user, password))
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
	creds := &fakeCreds{creds: vault.NewCredentials("ccproxy", password)}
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
	_, err := openDBAttempt(config.DB{Host: "h", Port: 5432, Name: "n", SSLMode: "require"}, creds, open, discardLog())(t.Context(), false)
	if err == nil || !strings.Contains(err.Error(), "vault down") {
		t.Errorf("err = %v, want the credential error", err)
	}
}

func TestDBOpenerRetriesWithBackoff(t *testing.T) {
	s := &fakeStore{}
	var attempts int
	open := func(context.Context, bool) (dbStore, error) {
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
	runToOpen(t, o)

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
	open := func(context.Context, bool) (dbStore, error) {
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
	open := func(ctx context.Context, _ bool) (dbStore, error) {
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

// A replica stays ready through a database outage once the store has been
// opened, so the Service keeps routing to it and cached keys keep working.
func TestDBOpenerReadyDespiteFailingPing(t *testing.T) {
	s := &fakeStore{pingErr: errors.New("server closed the connection")}
	o := newDBOpener(func(context.Context, bool) (dbStore, error) { return s, nil }, discardLog())
	if err := o.Ready(); !errors.Is(err, errDBNotOpen) {
		t.Errorf("Ready() before open = %v, want errDBNotOpen", err)
	}
	runToOpen(t, o)
	if err := o.Ready(); err != nil {
		t.Errorf("Ready() with a failing ping = %v, want nil", err)
	}
	if err := o.ping(); !errors.Is(err, errDBUnreachable) {
		t.Errorf("ping() = %v, want errDBUnreachable", err)
	}
	s.pingErr = nil
	if err := o.ping(); err != nil {
		t.Errorf("ping() = %v, want nil", err)
	}
	o.Close()
	if err := o.Ready(); !errors.Is(err, errDBNotOpen) {
		t.Errorf("Ready() after Close = %v, want errDBNotOpen", err)
	}
}

func TestDBOpenerPingLogsStateChanges(t *testing.T) {
	const password = "s3cr/et@pw"
	s := &fakeStore{}
	creds := &fakeCreds{creds: vault.NewCredentials("ccproxy", password)}
	open := func(context.Context, string, *slog.Logger) (dbStore, error) { return s, nil }
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	o := newDBOpener(openDBAttempt(config.DB{Host: "h", Port: 5432, Name: "n", SSLMode: "require"}, creds, open, log), log)
	runToOpen(t, o)
	defer o.Close()

	s.pingErr = errors.New("ping failed for password " + password)
	for range 3 {
		if err := o.ping(); !errors.Is(err, errDBUnreachable) {
			t.Fatalf("ping() = %v, want errDBUnreachable", err)
		}
	}
	s.pingErr = nil
	for range 3 {
		if err := o.ping(); err != nil {
			t.Fatalf("ping() = %v, want nil", err)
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

// watchOpener returns an opener whose watch ticks advance a fake clock by
// watchInterval and call onTick first; Run stops after ticks watch ticks.
// Retry backoffs return at once.
func watchOpener(open func() (dbStore, error), ticks int, onTick func(tick int)) (*dbOpener, *bytes.Buffer) {
	var buf bytes.Buffer
	o := newDBOpener(func(context.Context, bool) (dbStore, error) { return open() }, slog.New(slog.NewJSONHandler(&buf, nil)))
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }
	tick := 0
	o.sleep = func(ctx context.Context, d time.Duration) error {
		if d != o.watchInterval {
			return nil
		}
		if tick++; tick > ticks {
			return context.Canceled
		}
		now = now.Add(d)
		onTick(tick)
		return nil
	}
	return o, &buf
}

func TestDBOpenerReopensAfterSustainedPingFailure(t *testing.T) {
	old, fresh := &fakeStore{}, &fakeStore{}
	opens := 0
	o, buf := watchOpener(func() (dbStore, error) {
		opens++
		if opens == 1 {
			return old, nil
		}
		return fresh, nil
	}, 12, func(int) {
		// the password the first pool was opened with has been rotated
		old.pingErr = errors.New("password authentication failed")
	})
	o.Run(t.Context())

	if opens != 2 {
		t.Fatalf("opens = %d, want one reopen", opens)
	}
	o.closing.Wait()
	if old.closed.Load() != 1 {
		t.Errorf("old store closed %d times, want once", old.closed.Load())
	}
	if s, err := o.current(); err != nil || s != fresh {
		t.Errorf("current store = %v, %v; want the reopened one", s, err)
	}
	if n := strings.Count(buf.String(), "reopening with fresh credentials"); n != 1 {
		t.Errorf("reopen logged %d times, want once: %s", n, buf)
	}
	o.Close()
	if fresh.closed.Load() != 1 {
		t.Errorf("reopened store closed %d times by Close, want once", fresh.closed.Load())
	}
}

func TestDBOpenerDoesNotReopenOnBriefPingFailures(t *testing.T) {
	s := &fakeStore{}
	opens := 0
	// fails 5 ticks (50s) in every 6, never for reopenAfter (1m)
	o, _ := watchOpener(func() (dbStore, error) { opens++; return s, nil }, 30, func(tick int) {
		s.pingErr = nil
		if tick%6 != 0 {
			s.pingErr = errors.New("connection refused")
		}
	})
	o.Run(t.Context())
	if opens != 1 {
		t.Errorf("opens = %d, want 1: failures never lasted reopenAfter", opens)
	}
	if s.closed.Load() != 0 {
		t.Error("store closed without a reopen")
	}
}

func TestDBOpenerKeepsOldStoreWhileReopenFails(t *testing.T) {
	old := &fakeStore{pingErr: errors.New("connection refused")}
	opens := 0
	o, buf := watchOpener(func() (dbStore, error) {
		if opens++; opens == 1 {
			return old, nil
		}
		return nil, errors.New("password authentication failed")
	}, 100, func(int) {})
	watch := o.sleep
	retries := 0
	o.sleep = func(ctx context.Context, d time.Duration) error {
		if d == o.watchInterval {
			return watch(ctx, d)
		}
		if retries++; retries == 3 {
			if s, err := o.current(); err != nil || s != old {
				t.Errorf("current store while reopening = %v, %v; want the old one", s, err)
			}
			return context.Canceled
		}
		return nil
	}
	o.Run(t.Context())
	if opens != 4 {
		t.Errorf("opens = %d, want the first and 3 failed reopens", opens)
	}
	if old.closed.Load() != 0 {
		t.Error("old store closed although no new one opened")
	}
	if !strings.Contains(buf.String(), "database open failed") {
		t.Errorf("failed reopen not logged: %s", buf)
	}
}

func TestDBOpenerKeyLookupsFollowTheOpenStore(t *testing.T) {
	s := &fakeStore{}
	o := newDBOpener(func(context.Context, bool) (dbStore, error) { return s, nil }, discardLog())
	if _, err := o.LookupKey(t.Context(), nil); !errors.Is(err, errDBNotOpen) {
		t.Errorf("LookupKey before open = %v, want errDBNotOpen", err)
	}
	if _, err := o.GetRole(t.Context(), "agents"); !errors.Is(err, errDBNotOpen) {
		t.Errorf("GetRole before open = %v, want errDBNotOpen", err)
	}
	runToOpen(t, o)
	if k, err := o.LookupKey(t.Context(), nil); err != nil || k.Role != "agents" {
		t.Errorf("LookupKey = %+v, %v", k, err)
	}
	if r, err := o.GetRole(t.Context(), "agents"); err != nil || r.Name != "agents" {
		t.Errorf("GetRole = %+v, %v", r, err)
	}
	if k, err := o.CreateKey(t.Context(), store.NewKey{Role: "agents", Subject: "entity-1"}); err != nil || k.Subject != "entity-1" {
		t.Errorf("CreateKey = %+v, %v", k, err)
	}
	o.Close()
}

func TestRedactingStoreRedactsLookupErrors(t *testing.T) {
	const password = "s3cr/et@pw"
	inner := &fakeStore{lookupErr: errors.New("auth failed for " + password)}
	s := redactingStore{dbStore: inner, creds: vault.NewCredentials("ccproxy", password)}
	_, kerr := s.LookupKey(t.Context(), nil)
	_, rerr := s.GetRole(t.Context(), "agents")
	_, cerr := s.CreateKey(t.Context(), store.NewKey{})
	for _, err := range []error{kerr, rerr, cerr} {
		if err == nil || strings.Contains(err.Error(), password) || !strings.Contains(err.Error(), "[redacted]") {
			t.Errorf("err = %v, want it redacted", err)
		}
	}
	inner.lookupErr = store.ErrNotFound
	if _, err := s.LookupKey(t.Context(), nil); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("LookupKey err = %v, want store.ErrNotFound kept", err)
	}
	if _, err := s.GetRole(t.Context(), "agents"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetRole err = %v, want store.ErrNotFound kept", err)
	}
	if _, err := s.CreateKey(t.Context(), store.NewKey{}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("CreateKey err = %v, want store.ErrNotFound kept", err)
	}
}

type logValuer string

func (v logValuer) LogValue() slog.Value { return slog.StringValue(string(v)) }

func TestRedactingLogger(t *testing.T) {
	const password = "s3cr/et@pw"
	var buf bytes.Buffer
	log := redactingLogger(slog.New(slog.NewJSONHandler(&buf, nil)), password)
	log = log.With("dsn", "postgres://u:"+password+"@h").WithGroup("g")
	log.Warn("failed with "+password,
		"err", errors.New("conn "+password),
		"valuer", logValuer(password),
		"any", []string{password},
		slog.Group("nested", "pw", password),
		"n", 3)
	out := buf.String()
	if strings.Contains(out, password) {
		t.Errorf("log holds the password: %s", out)
	}
	if n := strings.Count(out, "[redacted]"); n != 6 {
		t.Errorf("redacted %d values, want 6: %s", n, out)
	}
	if !strings.Contains(out, `"n":3`) {
		t.Errorf("non-string attribute changed: %s", out)
	}
	plain := discardLog()
	if redactingLogger(plain, "") != plain {
		t.Error("empty password should not wrap the logger")
	}
}

func TestOpenDBAttemptRedactsMigrationLogs(t *testing.T) {
	const password = "s3cr/et@pw"
	creds := &fakeCreds{creds: vault.NewCredentials("ccproxy", password)}
	open := func(_ context.Context, _ string, log *slog.Logger) (dbStore, error) {
		log.Warn("release migration lock, discarding connection", "err", errors.New("conn with "+password))
		return &fakeStore{}, nil
	}
	var buf bytes.Buffer
	if _, err := openDBAttempt(config.DB{Host: "h", Port: 5432, Name: "n", SSLMode: "require"}, creds, open, slog.New(slog.NewJSONHandler(&buf, nil)))(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); strings.Contains(out, password) || !strings.Contains(out, "[redacted]") {
		t.Errorf("migration log not redacted: %s", out)
	}
}

// connectAuthErr is shaped like the error pgxpool returns when a new
// connection is refused: the PgError under a join and a per-dial wrapper.
func connectAuthErr(code, password string) error {
	pgErr := &pgconn.PgError{Severity: "FATAL", Code: code, Message: "password authentication failed for user \"ccproxy\" " + password}
	return fmt.Errorf("failed to connect: %w", errors.Join(fmt.Errorf("server error: %w", pgErr)))
}

func TestRedactingStoreClassifiesAuthFailures(t *testing.T) {
	const password = "s3cr/et@pw"
	inner := &fakeStore{}
	s := &redactingStore{dbStore: inner, creds: vault.NewCredentials("ccproxy", password)}
	for _, tc := range []struct {
		name string
		err  error
		auth bool
	}{
		{"invalid password", connectAuthErr("28P01", password), true},
		{"invalid authorization", connectAuthErr("28000", password), true},
		{"admin shutdown", connectAuthErr("57P01", password), false},
		{"plain", errors.New("connection refused " + password), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner.lookupErr, inner.pingErr = tc.err, tc.err
			_, kerr := s.LookupKey(t.Context(), nil)
			for _, err := range []error{kerr, s.Ping(t.Context())} {
				if errors.Is(err, errDBAuth) != tc.auth {
					t.Errorf("errors.Is(%v, errDBAuth) = %v, want %v", err, !tc.auth, tc.auth)
				}
				if strings.Contains(err.Error(), password) {
					t.Errorf("err holds the password: %v", err)
				}
			}
		})
	}
}

func TestOpenDBAttemptClassifiesAuthFailure(t *testing.T) {
	creds := &fakeCreds{creds: vault.NewCredentials("ccproxy", "pw")}
	open := func(context.Context, string, *slog.Logger) (dbStore, error) {
		return nil, connectAuthErr("28P01", "pw")
	}
	_, err := openDBAttempt(config.DB{Host: "h", Port: 5432, Name: "n", SSLMode: "require"}, creds, open, discardLog())(t.Context(), false)
	if !errors.Is(err, errDBAuth) || strings.Contains(err.Error(), "pw\"") {
		t.Errorf("err = %v, want a redacted errDBAuth", err)
	}
}

func TestOpenDBAttemptRefreshBypassesVaultCache(t *testing.T) {
	creds := &fakeCreds{creds: vault.NewCredentials("ccproxy", "pw")}
	open := func(context.Context, string, *slog.Logger) (dbStore, error) { return &fakeStore{}, nil }
	attempt := openDBAttempt(config.DB{Host: "h", Port: 5432, Name: "n", SSLMode: "require"}, creds, open, discardLog())
	if _, err := attempt(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if creds.refreshes.Load() != 1 || creds.calls.Load() != 0 {
		t.Errorf("refreshes, cached reads = %d, %d; want 1, 0", creds.refreshes.Load(), creds.calls.Load())
	}
	if _, err := attempt(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if creds.refreshes.Load() != 1 || creds.calls.Load() != 1 {
		t.Errorf("refreshes, cached reads = %d, %d; want 1, 1", creds.refreshes.Load(), creds.calls.Load())
	}
}

func TestDBOpenerRetriesRejectedOpenWithRefreshedCredentials(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want []bool
	}{
		{"auth failure", redactErr(connectAuthErr("28P01", ""), ""), []bool{false, true}},
		{"other failure", errors.New("connection refused"), []bool{false, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var refreshes []bool
			o := newDBOpener(func(_ context.Context, refresh bool) (dbStore, error) {
				if refreshes = append(refreshes, refresh); len(refreshes) == 1 {
					return nil, tc.err
				}
				return &fakeStore{}, nil
			}, discardLog())
			o.sleep = func(context.Context, time.Duration) error { return nil }
			runToOpen(t, o)
			defer o.Close()
			if len(refreshes) != 2 || refreshes[0] != tc.want[0] || refreshes[1] != tc.want[1] {
				t.Errorf("refresh per attempt = %v, want %v", refreshes, tc.want)
			}
		})
	}
}

// After a password rotation the old pool's sessions still answer pings, but
// lookups needing a new connection are refused; that alone must reopen.
func TestDBOpenerReopensOnAuthFailureWhilePingsPass(t *testing.T) {
	authErr := redactErr(connectAuthErr("28P01", ""), "")
	var opened []*fakeStore
	var refreshes []bool
	var openTimes []time.Time
	o, buf := watchOpener(nil, 12, func(int) {})
	o.open = func(_ context.Context, refresh bool) (dbStore, error) {
		s := &fakeStore{}
		if len(opened) < 2 {
			// the first reopen still reads the old password from Vault
			s.lookupErr = authErr
		}
		opened = append(opened, s)
		refreshes = append(refreshes, refresh)
		openTimes = append(openTimes, o.now())
		return s, nil
	}
	watch := o.sleep
	o.sleep = func(ctx context.Context, d time.Duration) error {
		err := watch(ctx, d)
		if err == nil && d == o.watchInterval {
			if _, lerr := o.LookupKey(t.Context(), nil); lerr != nil && !errors.Is(lerr, errDBAuth) {
				t.Errorf("LookupKey err = %v, want errDBAuth or nil", lerr)
			}
		}
		return err
	}
	o.Run(t.Context())

	if len(opened) != 3 {
		t.Fatalf("opens = %d, want 3: the first, a reopen still refused, then one that works", len(opened))
	}
	for i := 1; i < len(openTimes); i++ {
		if gap := openTimes[i].Sub(openTimes[i-1]); gap < o.authReopenEvery {
			t.Errorf("reopen %d came %v after the last, want at least %v", i, gap, o.authReopenEvery)
		}
		if !refreshes[i] {
			t.Errorf("reopen %d did not refresh the Vault credentials", i)
		}
	}
	o.closing.Wait()
	if opened[0].closed.Load() != 1 || opened[1].closed.Load() != 1 {
		t.Error("replaced stores not closed")
	}
	if s, err := o.current(); err != nil || s != opened[2] {
		t.Errorf("current store = %v, %v; want the last reopened one", s, err)
	}
	if n := strings.Count(buf.String(), "database rejected credentials"); n != 2 {
		t.Errorf("auth reopen logged %d times, want 2: %s", n, buf)
	}
	o.Close()
}

func TestDBOpenerIgnoresAuthFailureFromReplacedStore(t *testing.T) {
	old := &fakeStore{lookupErr: redactErr(connectAuthErr("28P01", ""), "")}
	fresh := &fakeStore{}
	o := newDBOpener(nil, discardLog())
	o.store = fresh
	o.signalAuthFailure(old)
	select {
	case <-o.authFailed:
		t.Error("a store no longer open signalled a reopen")
	default:
	}
	o.signalAuthFailure(fresh)
	select {
	case <-o.authFailed:
	default:
		t.Error("the open store's auth failure was not signalled")
	}
}

// Closing a replaced pool waits for its acquired connections, so it must not
// hold up Run; Close still waits for it.
func TestDBOpenerClosesReplacedStoreAsynchronously(t *testing.T) {
	release := make(chan struct{})
	old := &blockingCloseStore{release: release}
	fresh := &fakeStore{}
	o := newDBOpener(func(context.Context, bool) (dbStore, error) { return fresh, nil }, discardLog())
	o.store = old
	swapped := make(chan bool, 1)
	go func() { swapped <- o.openStore(t.Context(), true) }()
	select {
	case ok := <-swapped:
		if !ok {
			t.Fatal("openStore failed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("openStore blocked on closing the replaced store")
	}
	close(o.done)
	closed := make(chan struct{})
	go func() {
		o.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned before the replaced store finished closing")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return once the replaced store closed")
	}
	if old.closed.Load() != 1 || fresh.closed.Load() != 1 {
		t.Errorf("closed old, fresh = %d, %d; want 1, 1", old.closed.Load(), fresh.closed.Load())
	}
}

type blockingCloseStore struct {
	fakeStore
	release chan struct{}
}

func (b *blockingCloseStore) Close() {
	<-b.release
	b.fakeStore.Close()
}

func TestDBOpenerRetriesOnStoreSwappedMidCall(t *testing.T) {
	fresh := &fakeStore{}
	old := &fakeStore{lookupErr: errors.New("closed pool")}
	o := newDBOpener(nil, discardLog())
	o.store = old
	old.onLookup = func() {
		o.mu.Lock()
		o.store = fresh
		o.mu.Unlock()
	}
	if k, err := o.LookupKey(t.Context(), nil); err != nil || k.Role != "agents" {
		t.Errorf("LookupKey across a swap = %+v, %v; want the new store's answer", k, err)
	}
	if old.lookups.Load() != 1 || fresh.lookups.Load() != 1 {
		t.Errorf("lookups old, new = %d, %d; want 1, 1", old.lookups.Load(), fresh.lookups.Load())
	}

	stuck := &fakeStore{lookupErr: errors.New("connection refused")}
	o.store = stuck
	if _, err := o.LookupKey(t.Context(), nil); err == nil {
		t.Error("LookupKey on a failing store succeeded")
	}
	if stuck.lookups.Load() != 1 {
		t.Errorf("lookups = %d, want 1: no retry without a swap", stuck.lookups.Load())
	}
}

func TestDBOpenerAuthFailureCutsWatchSleepShort(t *testing.T) {
	first := &fakeStore{lookupErr: redactErr(connectAuthErr("28P01", ""), "")}
	reopened := make(chan bool, 1)
	opens := 0
	o := newDBOpener(func(_ context.Context, refresh bool) (dbStore, error) {
		if opens++; opens == 1 {
			return first, nil
		}
		reopened <- refresh
		return &fakeStore{}, nil
	}, discardLog())
	o.watchInterval, o.authReopenEvery = time.Hour, 0
	ctx, cancel := context.WithCancel(t.Context())
	go o.Run(ctx)
	defer func() { cancel(); o.Close() }()
	for {
		if s, err := o.current(); err == nil && s == first {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := o.LookupKey(t.Context(), nil); !errors.Is(err, errDBAuth) {
		t.Fatalf("LookupKey err = %v, want errDBAuth", err)
	}
	select {
	case refresh := <-reopened:
		if !refresh {
			t.Error("reopen did not refresh the Vault credentials")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no reopen within the hour-long watch interval")
	}
}
