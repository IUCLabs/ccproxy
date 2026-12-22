package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/internal/store"
)

var b64 = base64.RawURLEncoding

type issuer struct {
	srv       *httptest.Server
	key       *rsa.PrivateKey
	discovery atomic.Int32
	down      atomic.Bool
	keysHits  atomic.Int32
	keysDown  atomic.Bool
	keysHang  atomic.Bool
	keysBody  atomic.Pointer[string]
	keysMoved atomic.Bool
	discHang  atomic.Bool
	release   chan struct{}
	rotated   atomic.Pointer[rsa.PrivateKey]
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	is := &issuer{key: key, release: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		is.discovery.Add(1)
		if is.discHang.Load() {
			<-is.release
		}
		if is.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                is.srv.URL,
			"jwks_uri":                              is.srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		is.keysHits.Add(1)
		if is.keysDown.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		if is.keysHang.Load() {
			<-is.release
		}
		if is.keysMoved.Load() {
			http.Redirect(w, r, "/keys", http.StatusFound)
			return
		}
		if b := is.keysBody.Load(); b != nil {
			_, _ = w.Write([]byte(*b))
			return
		}
		kid, k := "k1", key
		if r := is.rotated.Load(); r != nil {
			kid, k = "k2", r
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid,
			"n": b64.EncodeToString(k.N.Bytes()),
			"e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		}}})
	})
	is.srv = httptest.NewServer(mux)
	t.Cleanup(is.srv.Close)
	t.Cleanup(func() { close(is.release) })
	return is
}

func signingInput(t *testing.T, alg, kid string, body map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": kid})
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return b64.EncodeToString(hdr) + "." + b64.EncodeToString(payload)
}

func sign(t *testing.T, key *rsa.PrivateKey, body map[string]any) string {
	t.Helper()
	return signKid(t, key, "k1", body)
}

func signKid(t *testing.T, key *rsa.PrivateKey, kid string, body map[string]any) string {
	t.Helper()
	in := signingInput(t, "RS256", kid, body)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64.EncodeToString(sig)
}

func (is *issuer) claims(mod func(map[string]any)) map[string]any {
	now := time.Now()
	c := map[string]any{
		"iss":    is.srv.URL,
		"aud":    "ccproxy",
		"sub":    "entity-1",
		"iat":    now.Unix(),
		"nbf":    now.Add(-time.Minute).Unix(),
		"exp":    now.Add(5 * time.Minute).Unix(),
		"k8s":    map[string]any{"ns": "agents", "sa": "default"},
		"groups": []string{"g1", "g2"},
	}
	if mod != nil {
		mod(c)
	}
	return c
}

// settleKeyFetches waits for go-oidc to release its last JWKS fetch, which it
// does after waking callers; until then later callers reuse that result.
func settleKeyFetches(t *testing.T) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for deadline := time.Now().Add(5 * time.Second); ; {
		if !bytes.Contains(buf[:runtime.Stack(buf, true)], []byte("(*RemoteKeySet).keysFromRemote.func1")) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("jwks fetch still in flight")
		}
		time.Sleep(time.Millisecond)
	}
}

func newVerifier(t *testing.T, is *issuer) *Verifier {
	t.Helper()
	v, err := New(is.srv.URL, "ccproxy", Options{HTTPClient: is.srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerifyValidToken(t *testing.T) {
	is := newIssuer(t)
	v := newVerifier(t, is)
	got, err := v.Verify(context.Background(), sign(t, is.key, is.claims(nil)))
	if err != nil {
		t.Fatal(err)
	}
	want := Identity{Subject: "entity-1", Namespace: "agents", ServiceAccount: "default", Groups: []string{"g1", "g2"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Verify = %+v, want %+v", got, want)
	}
	if got.ServiceAccountName() != "agents/default" {
		t.Errorf("ServiceAccountName = %q", got.ServiceAccountName())
	}
}

func TestVerifyAudienceList(t *testing.T) {
	is := newIssuer(t)
	v := newVerifier(t, is)
	raw := sign(t, is.key, is.claims(func(c map[string]any) { c["aud"] = []string{"other", "ccproxy"} }))
	if _, err := v.Verify(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyOptionalClaimsAbsent(t *testing.T) {
	is := newIssuer(t)
	v := newVerifier(t, is)
	raw := sign(t, is.key, is.claims(func(c map[string]any) {
		delete(c, "k8s")
		delete(c, "groups")
	}))
	got, err := v.Verify(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != "entity-1" || got.ServiceAccountName() != "" || got.Groups != nil {
		t.Errorf("Verify = %+v", got)
	}
}

func TestVerifyIgnoresDottedLiteralKeys(t *testing.T) {
	is := newIssuer(t)
	v := newVerifier(t, is)
	raw := sign(t, is.key, is.claims(func(c map[string]any) {
		delete(c, "k8s")
		c["k8s.ns"] = "agents"
		c["k8s.sa"] = "default"
	}))
	got, err := v.Verify(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.ServiceAccountName() != "" {
		t.Errorf("ServiceAccountName = %q, want empty", got.ServiceAccountName())
	}
}

func TestVerifyRejects(t *testing.T) {
	is := newIssuer(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  func() string
	}{
		{"wrong audience", func() string {
			return sign(t, is.key, is.claims(func(c map[string]any) { c["aud"] = "ccproxy-admin" }))
		}},
		{"wrong issuer", func() string {
			return sign(t, is.key, is.claims(func(c map[string]any) { c["iss"] = "https://issuer.example.com" }))
		}},
		{"expired", func() string {
			return sign(t, is.key, is.claims(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }))
		}},
		{"not yet valid", func() string {
			return sign(t, is.key, is.claims(func(c map[string]any) { c["nbf"] = time.Now().Add(time.Hour).Unix() }))
		}},
		{"bad signature", func() string { return sign(t, other, is.claims(nil)) }},
		{"tampered payload", func() string {
			parts := strings.Split(sign(t, is.key, is.claims(nil)), ".")
			body, _ := json.Marshal(is.claims(func(c map[string]any) { c["sub"] = "entity-2" }))
			return parts[0] + "." + b64.EncodeToString(body) + "." + parts[2]
		}},
		{"missing sub", func() string {
			return sign(t, is.key, is.claims(func(c map[string]any) { delete(c, "sub") }))
		}},
		{"groups not a list", func() string {
			return sign(t, is.key, is.claims(func(c map[string]any) { c["groups"] = "g1" }))
		}},
		{"k8s not an object", func() string {
			return sign(t, is.key, is.claims(func(c map[string]any) { c["k8s"] = "agents/default" }))
		}},
		{"no exp", func() string {
			return sign(t, is.key, is.claims(func(c map[string]any) { delete(c, "exp") }))
		}},
		{"alg none", func() string { return signingInput(t, "none", "k1", is.claims(nil)) + "." }},
		{"hs256 keyed with public modulus", func() string {
			in := signingInput(t, "HS256", "k1", is.claims(nil))
			mac := hmac.New(sha256.New, is.key.N.Bytes())
			mac.Write([]byte(in))
			return in + "." + b64.EncodeToString(mac.Sum(nil))
		}},
		{"garbage", func() string { return "not-a-jwt" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newVerifier(t, is)
			_, err := v.Verify(context.Background(), tc.raw())
			if !errors.Is(err, ErrInvalidToken) {
				t.Errorf("Verify err = %v, want ErrInvalidToken", err)
			}
		})
	}
}

func TestVerifyIssuerUnavailableBacksOff(t *testing.T) {
	is := newIssuer(t)
	is.down.Store(true)
	v := newVerifier(t, is)
	now := time.Now()
	v.now = func() time.Time { return now }
	raw := sign(t, is.key, is.claims(nil))

	for range 2 {
		if _, err := v.Verify(context.Background(), raw); !errors.Is(err, ErrIssuerUnavailable) {
			t.Fatalf("Verify err = %v, want ErrIssuerUnavailable", err)
		}
	}
	if n := is.discovery.Load(); n != 1 {
		t.Errorf("discovery requests = %d, want 1 within the backoff", n)
	}

	is.down.Store(false)
	now = now.Add(DefaultBackoff)
	if _, err := v.Verify(context.Background(), raw); err != nil {
		t.Fatalf("Verify after backoff: %v", err)
	}
	if _, err := v.Verify(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	if n := is.discovery.Load(); n != 2 {
		t.Errorf("discovery requests = %d, want 2", n)
	}
}

func TestVerifyKeysUnavailable(t *testing.T) {
	is := newIssuer(t)
	is.keysDown.Store(true)
	v := newVerifier(t, is)
	now := time.Now()
	v.now = func() time.Time { return now }
	raw := sign(t, is.key, is.claims(nil))

	for range 2 {
		if _, err := v.Verify(context.Background(), raw); !errors.Is(err, ErrIssuerUnavailable) {
			t.Fatalf("Verify err = %v, want ErrIssuerUnavailable", err)
		}
	}
	if n := is.keysHits.Load(); n != 1 {
		t.Errorf("jwks requests = %d, want 1 within the interval", n)
	}

	settleKeyFetches(t)
	is.keysDown.Store(false)
	now = now.Add(DefaultBackoff)
	if _, err := v.Verify(context.Background(), raw); err != nil {
		t.Fatalf("Verify after interval: %v", err)
	}
}

func TestVerifyCancelledWhileFetchingKeys(t *testing.T) {
	is := newIssuer(t)
	is.keysHang.Store(true)
	v := newVerifier(t, is)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.Verify(ctx, sign(t, is.key, is.claims(nil))); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("Verify err = %v, want ErrIssuerUnavailable", err)
	}
}

func TestVerifyJWKSRefreshInterval(t *testing.T) {
	is := newIssuer(t)
	v := newVerifier(t, is)
	now := time.Now()
	v.now = func() time.Time { return now }
	if _, err := v.Verify(context.Background(), sign(t, is.key, is.claims(nil))); err != nil {
		t.Fatal(err)
	}

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := v.Verify(context.Background(), sign(t, other, is.claims(nil))); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("Verify err = %v, want ErrInvalidToken", err)
		}
	}
	is.rotated.Store(other)
	rotated := signKid(t, other, "k2", is.claims(nil))
	if _, err := v.Verify(context.Background(), rotated); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("Verify err = %v, want ErrIssuerUnavailable within the interval", err)
	}
	if n := is.keysHits.Load(); n != 1 {
		t.Errorf("jwks requests = %d, want 1 within the interval", n)
	}

	settleKeyFetches(t)
	now = now.Add(DefaultBackoff)
	if _, err := v.Verify(context.Background(), rotated); err != nil {
		t.Fatalf("Verify rotated key after interval: %v", err)
	}
	if n := is.keysHits.Load(); n != 2 {
		t.Errorf("jwks requests = %d, want 2", n)
	}
}

func TestVerifyBadJWKSBody(t *testing.T) {
	for _, body := range []string{"<html>oops</html>", `{"keys":[`, `{}`} {
		t.Run(body, func(t *testing.T) {
			is := newIssuer(t)
			is.keysBody.Store(&body)
			v := newVerifier(t, is)
			now := time.Now()
			v.now = func() time.Time { return now }
			raw := sign(t, is.key, is.claims(nil))
			for range 2 {
				if _, err := v.Verify(context.Background(), raw); !errors.Is(err, ErrIssuerUnavailable) {
					t.Fatalf("Verify err = %v, want ErrIssuerUnavailable", err)
				}
			}
			settleKeyFetches(t)
			is.keysBody.Store(nil)
			now = now.Add(DefaultBackoff)
			if _, err := v.Verify(context.Background(), raw); err != nil {
				t.Fatalf("Verify after interval: %v", err)
			}
		})
	}
}

func TestVerifyJWKSRedirect(t *testing.T) {
	is := newIssuer(t)
	is.keysMoved.Store(true)
	v := newVerifier(t, is)
	if _, err := v.Verify(context.Background(), sign(t, is.key, is.claims(nil))); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("Verify err = %v, want ErrIssuerUnavailable", err)
	}
	if n := is.keysHits.Load(); n != 1 {
		t.Errorf("jwks requests = %d, want 1", n)
	}
}

type fakeKeySet struct {
	calls int
	first func()
}

func (f *fakeKeySet) VerifySignature(context.Context, string) ([]byte, error) {
	f.calls++
	if f.calls == 1 {
		f.first()
		return nil, errors.New("failed to verify id token signature")
	}
	return []byte("ok"), nil
}

func TestKeySetRetriesWhenCacheMayHaveChanged(t *testing.T) {
	raw := signingInput(t, "RS256", "k2", nil) + ".sig"
	for _, tc := range []struct {
		name      string
		kids      map[string]bool
		fetch     bool
		wantCalls int
	}{
		{"fetch landed mid-verify", map[string]bool{"k1": true}, true, 2},
		{"kid in last good set", map[string]bool{"k2": true}, false, 2},
		{"kid unknown and no fetch", map[string]bool{"k1": true}, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &jwksTransport{kids: tc.kids}
			fk := &fakeKeySet{first: func() {
				if tc.fetch {
					tr.fetches++
				}
			}}
			_, err := keySet{fk, tr}.VerifySignature(context.Background(), raw)
			if fk.calls != tc.wantCalls {
				t.Errorf("calls = %d, want %d", fk.calls, tc.wantCalls)
			}
			if (err == nil) != (tc.wantCalls == 2) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestVerifyConcurrentRotation(t *testing.T) {
	is := newIssuer(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	v := newVerifier(t, is)
	base := time.Now()
	var off atomic.Int64
	v.now = func() time.Time { return base.Add(time.Duration(off.Load())) }
	claims := is.claims(func(c map[string]any) { c["exp"] = base.Add(1000 * time.Hour).Unix() })
	toks := []string{signKid(t, is.key, "k1", claims), signKid(t, other, "k2", claims)}

	rounds, workers := 1000, 32
	if testing.Short() {
		rounds, workers = 100, 16
	}
	var rejected atomic.Int32
	for r := range rounds {
		i := r % 2
		if i == 1 {
			is.rotated.Store(other)
		} else {
			is.rotated.Store(nil)
		}
		settleKeyFetches(t)
		off.Add(int64(DefaultBackoff))
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				if _, err := v.Verify(context.Background(), toks[i]); err != nil {
					rejected.Add(1)
				}
			})
		}
		wg.Wait()
	}
	if n := rejected.Load(); n > 0 {
		t.Errorf("%d valid tokens rejected across key rotations", n)
	}
}

func TestVerifyCancelledDuringDiscovery(t *testing.T) {
	is := newIssuer(t)
	is.discHang.Store(true)
	v := newVerifier(t, is)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := v.Verify(ctx, sign(t, is.key, is.claims(nil))); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("Verify err = %v, want ErrIssuerUnavailable", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Verify took %v, want it to return on ctx cancel", d)
	}
}

func TestNewRequiresIssuerAndAudience(t *testing.T) {
	if _, err := New("", "ccproxy", Options{}); err == nil {
		t.Error("New without issuer succeeded")
	}
	if _, err := New("https://issuer.example.com", "", Options{}); err == nil {
		t.Error("New without audience succeeded")
	}
}

func TestAllowed(t *testing.T) {
	pod := Identity{Subject: "entity-1", Namespace: "agents", ServiceAccount: "default", Groups: []string{"g1", "g2"}}
	for _, tc := range []struct {
		name string
		id   Identity
		role store.Role
		want bool
	}{
		{"no bindings", pod, store.Role{}, false},
		{"service account", pod, store.Role{BoundServiceAccounts: []string{"other/x", "agents/default"}}, true},
		{"service account other namespace", pod, store.Role{BoundServiceAccounts: []string{"agents2/default"}}, false},
		{"service account other name", pod, store.Role{BoundServiceAccounts: []string{"agents/builder"}}, false},
		{"namespace only binding", pod, store.Role{BoundServiceAccounts: []string{"agents"}}, false},
		{"group", pod, store.Role{BoundGroups: []string{"g2"}}, true},
		{"group miss", pod, store.Role{BoundGroups: []string{"g3"}}, false},
		{"group case differs", pod, store.Role{BoundGroups: []string{"G1"}}, false},
		{"entity", pod, store.Role{BoundEntities: []string{"entity-1"}}, true},
		{"entity miss", pod, store.Role{BoundEntities: []string{"entity-2"}}, false},
		{"group bound to sa name", pod, store.Role{BoundGroups: []string{"agents/default"}}, false},
		{"entity bound to sa name", pod, store.Role{BoundEntities: []string{"agents/default"}}, false},
		{"missing sa claim", Identity{Subject: "entity-1", Namespace: "agents"}, store.Role{BoundServiceAccounts: []string{"agents/"}}, false},
		{"missing ns claim", Identity{Subject: "entity-1", ServiceAccount: "default"}, store.Role{BoundServiceAccounts: []string{"/default"}}, false},
		{"empty group never matches", Identity{Subject: "entity-1", Groups: []string{""}}, store.Role{BoundGroups: []string{""}}, false},
		{"empty subject never matches", Identity{}, store.Role{BoundEntities: []string{""}}, false},
		{"any binding suffices", pod, store.Role{BoundServiceAccounts: []string{"x/y"}, BoundGroups: []string{"g9"}, BoundEntities: []string{"entity-1"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Allowed(tc.id, tc.role); got != tc.want {
				t.Errorf("Allowed = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestVerifyJWKSTimeout(t *testing.T) {
	is := newIssuer(t)
	is.keysHang.Store(true)
	v, err := New(is.srv.URL, "ccproxy", Options{HTTPClient: is.srv.Client(), Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), sign(t, is.key, is.claims(nil))); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("Verify err = %v, want ErrIssuerUnavailable", err)
	}
}

func TestVerifyUndecodableJWKSKey(t *testing.T) {
	is := newIssuer(t)
	body := `{"keys":[{"kty":"RSA","kid":"a"}]}`
	is.keysBody.Store(&body)
	v := newVerifier(t, is)
	now := time.Now()
	v.now = func() time.Time { return now }
	if _, err := v.Verify(context.Background(), sign(t, is.key, is.claims(nil))); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("Verify err = %v, want ErrIssuerUnavailable", err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), signKid(t, other, "a", is.claims(nil))); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("Verify rotated kid err = %v, want ErrIssuerUnavailable within the interval", err)
	}
	settleKeyFetches(t)
	is.keysBody.Store(nil)
	now = now.Add(DefaultBackoff)
	if _, err := v.Verify(context.Background(), sign(t, is.key, is.claims(nil))); err != nil {
		t.Fatalf("Verify after interval: %v", err)
	}
}

func TestVerifySkipsUnsupportedJWKSKeys(t *testing.T) {
	is := newIssuer(t)
	body, _ := json.Marshal(map[string]any{"keys": []map[string]string{
		{"kty": "EC", "alg": "ES256K", "kid": "x1", "crv": "secp256k1", "x": "AA", "y": "AA"},
		{"kty": "OKP", "kid": "x2", "crv": "X448", "x": "AA"},
		{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1",
			"n": b64.EncodeToString(is.key.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(is.key.E)).Bytes())},
	}})
	s := string(body)
	is.keysBody.Store(&s)
	v := newVerifier(t, is)
	if _, err := v.Verify(context.Background(), sign(t, is.key, is.claims(nil))); err != nil {
		t.Fatal(err)
	}
}

func TestBearer(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   string
		ok     bool
	}{
		{"Bearer abc.def.ghi", "abc.def.ghi", true},
		{"bearer abc", "abc", true},
		{"BEARER  abc ", "abc", true},
		{"", "", false},
		{"Bearer", "", false},
		{"Bearer ", "", false},
		{"Bearer    ", "", false},
		{"Basic dXNlcjpwYXNz", "", false},
		{"Bearerabc", "", false},
		{"abc", "", false},
	} {
		got, ok := Bearer(tc.header)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("Bearer(%q) = %q, %v; want %q, %v", tc.header, got, ok, tc.want, tc.ok)
		}
	}
}
