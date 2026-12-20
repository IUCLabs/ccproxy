package main

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
)

func run(ctx context.Context, args ...string) (string, error) {
	var out bytes.Buffer
	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	return out.String(), err
}

func TestVersionFlag(t *testing.T) {
	out, err := run(t.Context(), "--version")
	if err != nil {
		t.Fatal(err)
	}
	if out != version+"\n" {
		t.Errorf("output = %q, want %q", out, version+"\n")
	}
}

func TestServeStopsCleanlyWhenCancelled(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	out, err := run(ctx, "serve")
	if err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(out, `"msg":"ccproxy listening"`) {
		t.Errorf("no startup log in %q", out)
	}
}

func TestServeReportsAddressInUse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	t.Setenv("LISTEN_ADDR", ln.Addr().String())

	if _, err := run(t.Context(), "serve"); err == nil {
		t.Fatal("serve succeeded on an address already in use")
	}
}
