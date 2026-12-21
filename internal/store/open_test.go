package store

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/IUCLabs/golib/pg"
)

func TestOpenConnectTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	// accepts and never answers, so only the timeout can end the attempt
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
		}
	}()
	dsn := pg.DSN("127.0.0.1", ln.Addr().(*net.TCPAddr).Port, "ccproxy", "example", "ccproxy", "disable")

	start := time.Now()
	_, err = Open(t.Context(), dsn, Options{ConnectTimeout: 200 * time.Millisecond, MigrateTimeout: time.Hour})
	if err == nil {
		t.Fatal("Open succeeded against a silent server")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want a deadline error", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Open took %v, want it cut off by ConnectTimeout", d)
	}
}
