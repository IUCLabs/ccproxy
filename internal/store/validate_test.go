package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	testName  = "user@example.com"
	testAlias = "max-a"
)

func validRole() Role {
	return Role{
		Name:                 "agents",
		Subscriptions:        []string{testAlias},
		TTL:                  168 * time.Hour,
		MaxTTL:               720 * time.Hour,
		MaxKeysPerClient:     5,
		BoundServiceAccounts: []string{"agents/default"},
	}
}

func TestSubscriptionValidate(t *testing.T) {
	cases := []struct {
		name string
		sub  Subscription
		ok   bool
	}{
		{"email name", Subscription{Name: testName, Alias: "max-a"}, true},
		{"underscore alias", Subscription{Name: "team.sub", Alias: "max_a1"}, true},
		{"empty name", Subscription{Name: "", Alias: "max-a"}, false},
		{"slash in name", Subscription{Name: "a/b", Alias: "max-a"}, false},
		{"padded name", Subscription{Name: " " + testName, Alias: "max-a"}, false},
		{"control char", Subscription{Name: "a\nb", Alias: "max-a"}, false},
		{"dot", Subscription{Name: ".", Alias: "max-a"}, false},
		{"dot dot", Subscription{Name: "..", Alias: "max-a"}, false},
		{"dots inside", Subscription{Name: "a..b", Alias: "max-a"}, true},
		{"invalid utf-8", Subscription{Name: "a\xffb", Alias: "max-a"}, false},
		{"invalid utf-8 padded", Subscription{Name: " \xff", Alias: "max-a"}, false},
		{"long name", Subscription{Name: strings.Repeat("a", maxNameLen+1), Alias: "max-a"}, false},
		{"email alias", Subscription{Name: testName, Alias: testName}, false},
		{"upper alias", Subscription{Name: testName, Alias: "Max"}, false},
		{"empty alias", Subscription{Name: testName, Alias: ""}, false},
		{"long alias", Subscription{Name: testName, Alias: strings.Repeat("a", 64)}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.sub.Validate()
			if tc.ok != (err == nil) {
				t.Fatalf("Validate() = %v, want ok=%v", err, tc.ok)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Fatalf("Validate() = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestSubscriptionNameNeverInErrors(t *testing.T) {
	for _, name := range []string{" " + testName, testName + "/x", testName + "\t", strings.Repeat(testName, 20), testName + "\xff"} {
		err := ValidateSubscriptionName(name)
		if err == nil {
			t.Fatalf("expected an error")
		}
		if strings.Contains(err.Error(), "example.com") {
			t.Fatalf("error %q leaks the subscription name", err)
		}
	}
	r := validRole()
	r.Subscriptions = []string{testName}
	if err := r.Validate(); !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "example.com") {
		t.Fatalf("role listing a name = %v; want ErrInvalid without the name", err)
	}
}

func TestSubscriptionLogValueOmitsName(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	log.Info("loaded", "subscription", Subscription{Name: testName, Alias: "max-a", Enabled: true})
	out := buf.String()
	if strings.Contains(out, "example.com") {
		t.Fatalf("log line leaks the name: %s", out)
	}
	if !strings.Contains(out, `"alias":"max-a"`) {
		t.Fatalf("log line lacks the alias: %s", out)
	}
}

func TestRoleLogValue(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	r := validRole()
	r.Subscriptions = []string{testAlias, "max-b"}
	log.Info("loaded", "role", r)
	out := buf.String()
	for _, want := range []string{`"name":"agents"`, `"subscriptions":2`, `"ttl":`, `"max_ttl":`} {
		if !strings.Contains(out, want) {
			t.Fatalf("log line lacks %s: %s", want, out)
		}
	}
}

func TestRoleValidate(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Role)
		ok     bool
	}{
		{"valid", func(*Role) {}, true},
		{"no subscriptions", func(r *Role) { r.Subscriptions = nil }, true},
		{"ttl equals max", func(r *Role) { r.MaxTTL = r.TTL }, true},
		{"years allowed", func(r *Role) { r.MaxTTL = 5 * 365 * 24 * time.Hour }, true},
		{"bad name", func(r *Role) { r.Name = "Agents" }, false},
		{"name with slash", func(r *Role) { r.Name = "a/b" }, false},
		{"zero ttl", func(r *Role) { r.TTL = 0 }, false},
		{"fractional ttl", func(r *Role) { r.TTL = 1500 * time.Millisecond; r.MaxTTL = time.Hour }, false},
		{"max below ttl", func(r *Role) { r.MaxTTL = time.Hour }, false},
		{"fractional max", func(r *Role) { r.MaxTTL += time.Millisecond }, false},
		{"negative cap", func(r *Role) { r.MaxKeysPerClient = -1 }, false},
		{"cap at int32 max", func(r *Role) { r.MaxKeysPerClient = math.MaxInt32 }, true},
		{"cap above int32", func(r *Role) { r.MaxKeysPerClient = math.MaxInt32 + 1 }, false},
		{"bad subscription", func(r *Role) { r.Subscriptions = []string{""} }, false},
		{"email-shaped subscription", func(r *Role) { r.Subscriptions = []string{testName} }, false},
		{"upper-case subscription", func(r *Role) { r.Subscriptions = []string{"Max-a"} }, false},
		{"duplicate subscription", func(r *Role) { r.Subscriptions = []string{testAlias, testAlias} }, false},
		{"empty binding", func(r *Role) { r.BoundGroups = []string{""} }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := validRole()
			tc.mutate(&r)
			err := r.Validate()
			if tc.ok != (err == nil) {
				t.Fatalf("Validate() = %v, want ok=%v", err, tc.ok)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Fatalf("Validate() = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestNewKeyValidate(t *testing.T) {
	valid := NewKey{
		Hash:      make([]byte, HashLen),
		Role:      "agents",
		Subject:   "agents/default",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	cases := []struct {
		name   string
		mutate func(*NewKey)
		ok     bool
	}{
		{"valid", func(*NewKey) {}, true},
		{"capped", func(n *NewKey) { n.MaxActive = 5 }, true},
		{"short hash", func(n *NewKey) { n.Hash = n.Hash[:16] }, false},
		{"bad role", func(n *NewKey) { n.Role = "" }, false},
		{"no subject", func(n *NewKey) { n.Subject = "" }, false},
		{"no expiry", func(n *NewKey) { n.ExpiresAt = time.Time{} }, false},
		{"negative cap", func(n *NewKey) { n.MaxActive = -1 }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := valid
			tc.mutate(&n)
			err := n.Validate()
			if tc.ok != (err == nil) {
				t.Fatalf("Validate() = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestKeyActive(t *testing.T) {
	now := time.Now()
	revoked := now.Add(-time.Minute)
	cases := []struct {
		name string
		key  Key
		want bool
	}{
		{"live", Key{ExpiresAt: now.Add(time.Hour)}, true},
		{"expired", Key{ExpiresAt: now.Add(-time.Second)}, false},
		{"expires now", Key{ExpiresAt: now}, false},
		{"revoked", Key{ExpiresAt: now.Add(time.Hour), RevokedAt: &revoked}, false},
	}
	for _, tc := range cases {
		if got := tc.key.Active(now); got != tc.want {
			t.Errorf("%s: Active() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestValidateSubject(t *testing.T) {
	for _, ok := range []string{"entity-1", "0b6c1f2e-9a1d-4c3b-8e2f-1a2b3c4d5e6f", "system:serviceaccount:ns:sa", "a.b_c", strings.Repeat("a", 128)} {
		if err := ValidateSubject(ok); err != nil {
			t.Errorf("ValidateSubject(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", testName, "a/b", "a b", "é", strings.Repeat("a", 129), "a\n"} {
		err := ValidateSubject(bad)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("ValidateSubject(%q) = %v, want ErrInvalid", bad, err)
		}
		if err != nil && strings.Contains(err.Error(), testName) {
			t.Errorf("error echoes subject: %v", err)
		}
	}
}

// Inputs that cannot match a row are answered without touching the pool, so a
// Store with no pool must handle them.
func TestRejectsWithoutQuerying(t *testing.T) {
	s := &Store{}
	ctx := context.Background()
	if _, err := s.LookupKey(ctx, []byte("short")); !errors.Is(err, ErrNotFound) {
		t.Errorf("LookupKey(short) = %v, want ErrNotFound", err)
	}
	if _, err := s.GetKey(ctx, "not-a-uuid"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetKey(bad id) = %v, want ErrNotFound", err)
	}
	if _, _, err := s.RevokeKey(ctx, "12345", "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("RevokeKey(bad id) = %v, want ErrNotFound", err)
	}
	if _, err := s.RevokeKeys(ctx, KeyFilter{}, "x"); !errors.Is(err, ErrInvalid) {
		t.Errorf("RevokeKeys(empty filter) = %v, want ErrInvalid", err)
	}
	if _, err := s.RevokeKeys(ctx, KeyFilter{Active: new(true), Limit: 5}, "x"); !errors.Is(err, ErrInvalid) {
		t.Errorf("RevokeKeys(only active and limit) = %v, want ErrInvalid", err)
	}
	if _, err := s.ListKeys(ctx, KeyFilter{Limit: -1}); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListKeys(negative limit) = %v, want ErrInvalid", err)
	}
	if err := s.TouchKeys(ctx, map[string]time.Time{"bad": time.Now()}); err != nil {
		t.Errorf("TouchKeys(only bad ids) = %v, want nil", err)
	}
	if _, err := s.PutSubscription(ctx, Subscription{Name: testName}); !errors.Is(err, ErrInvalid) {
		t.Errorf("PutSubscription(no alias) = %v, want ErrInvalid", err)
	}
	if _, err := s.PutRole(ctx, Role{Name: "agents"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("PutRole(no ttl) = %v, want ErrInvalid", err)
	}
	if _, err := s.CreateKey(ctx, NewKey{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("CreateKey(empty) = %v, want ErrInvalid", err)
	}
}

func TestMapErr(t *testing.T) {
	other := errors.New("boom")
	cases := []struct {
		in   error
		want error
	}{
		{nil, nil},
		{pgx.ErrNoRows, ErrNotFound},
		{fmt.Errorf("wrapped: %w", pgx.ErrNoRows), ErrNotFound},
		{&pgconn.PgError{Code: "23505", ConstraintName: "subscriptions_alias_key"}, ErrConflict},
		{&pgconn.PgError{Code: "23503", ConstraintName: "keys_role_fkey"}, ErrNotFound},
		{&pgconn.PgError{Code: "23514"}, ErrInvalid},
		{&pgconn.PgError{Code: "22P02"}, ErrInvalid},
		{&pgconn.PgError{Code: "22021"}, ErrInvalid},
		{&pgconn.PgError{Code: "22P05"}, ErrInvalid},
		{&pgconn.PgError{Code: "40001"}, nil},
		{other, other},
	}
	for _, tc := range cases {
		got := mapErr(tc.in)
		switch {
		case tc.in == nil:
			if got != nil {
				t.Errorf("mapErr(nil) = %v", got)
			}
		case tc.want == nil:
			if !errors.Is(got, tc.in) {
				t.Errorf("mapErr(%v) = %v, want it passed through", tc.in, got)
			}
		case !errors.Is(got, tc.want):
			t.Errorf("mapErr(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestMapErrDropsDetail(t *testing.T) {
	err := mapErr(&pgconn.PgError{
		Code:           "23505",
		Message:        "duplicate key value violates unique constraint",
		Detail:         "Key (name)=(" + testName + ") already exists.",
		ConstraintName: "subscriptions_pkey",
	})
	if strings.Contains(err.Error(), "example.com") {
		t.Fatalf("mapped error %q leaks a row value", err)
	}
}

func TestMapErrEncodingDropsMessage(t *testing.T) {
	for _, code := range []string{"22021", "22P05"} {
		err := mapErr(&pgconn.PgError{
			Code:    code,
			Message: "invalid byte sequence for encoding \"UTF8\": " + testName,
		})
		if !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "example.com") {
			t.Fatalf("mapErr(%s) = %v; want ErrInvalid without the driver message", code, err)
		}
	}
}

func TestAliasErrorDoesNotEchoInput(t *testing.T) {
	err := Subscription{Name: testName, Alias: testName}.Validate()
	if err == nil || strings.Contains(err.Error(), "example.com") {
		t.Fatalf("Validate() = %v; want an error without the input", err)
	}
}
