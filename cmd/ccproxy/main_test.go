package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

const runMainEnv = "CCPROXY_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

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

func TestSecondSignalKillsDrainingServer(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), os.Args[0], "serve")
	cmd.Env = append(os.Environ(), runMainEnv+"=1", "LISTEN_ADDR=127.0.0.1:0")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read startup log: %v", err)
	}
	var started struct{ Addr string }
	if err := json.Unmarshal(line, &started); err != nil {
		t.Fatalf("startup log %q: %v", line, err)
	}

	// a request whose body never arrives holds the drain open
	held, err := net.Dial("tcp", started.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	if _, err := io.WriteString(held, "GET /healthz HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// connections are accepted in order, so this reply proves held was accepted
	resp, err := http.Get("http://" + started.Addr + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("readyz without a key source = %d, want 503", resp.StatusCode)
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		c, err := net.Dial("tcp", started.Addr)
		if err != nil {
			break
		}
		_ = c.Close()
		if time.Now().After(deadline) {
			t.Fatal("listener still open 10s after SIGTERM")
		}
	}

	// the first signal must start a drain, not end the process
	if err := held.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var ne net.Error
	if _, err := held.Read(make([]byte, 1)); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("held connection read = %v, want a timeout while the server drains", err)
	}

	// repeat the signal: default handling returns shortly after the drain starts
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	giveUp := time.After(10 * time.Second)
	for done := false; !done; {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
			done = true
		case <-giveUp:
			t.Fatal("server still running 10s after repeated SIGTERMs")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if ws := cmd.ProcessState.Sys().(syscall.WaitStatus); !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Errorf("server ended with %v, want it killed by the second SIGTERM", cmd.ProcessState)
	}
}

func TestServeRejectsBadConfig(t *testing.T) {
	for _, tc := range []struct{ name, env, value string }{
		{"missing dev config", "DEV_CONFIG_FILE", "/nonexistent/dev.json"},
		{"bad upstream", "UPSTREAM_URL", "not-a-url"},
		{"bad drain timeout", "DRAIN_TIMEOUT", "forever"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LISTEN_ADDR", "127.0.0.1:0")
			t.Setenv(tc.env, tc.value)
			if _, err := run(t.Context(), "serve"); err == nil {
				t.Fatal("serve succeeded")
			}
		})
	}
}
