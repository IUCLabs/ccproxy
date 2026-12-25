package proxy

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/ccproxy/internal/metrics"
)

const sseStream = "event: message_start\r\n" +
	`data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-5-20250929","content":[],"usage":{"input_tokens":25,"cache_creation_input_tokens":100,"cache_read_input_tokens":2000,"output_tokens":1}}}` + "\r\n\r\n" +
	"event: content_block_start\n" +
	`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}` + "\n\n" +
	": keep-alive comment\n\n" +
	"event: ping\n" +
	`data: {"type": "ping"}` + "\n\n" +
	"event: content_block_delta\n" +
	`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"event: message_delta\ndata: {\"usage\":{\"output_tokens\":999}}"}}` + "\n\n" +
	"event: content_block_stop\n" +
	`data: {"type":"content_block_stop","index":0}` + "\n\n" +
	"event: message_delta\n" +
	`data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":7}}` + "\n\n" +
	"event: message_delta\n" +
	`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":25,"output_tokens":15}}` + "\n\n" +
	"event: message_stop\n" +
	`data: {"type":"message_stop"}` + "\n\n"

var sseWant = usage{
	model: "claude-sonnet-4-5-20250929",
	u:     metrics.Usage{Input: 25, Output: 15, CacheCreation: 100, CacheRead: 2000},
	seen:  true,
}

func TestSSEUsageAnySplit(t *testing.T) {
	for size := 1; size <= len(sseStream); size++ {
		s := &sseUsage{}
		for i := 0; i < len(sseStream); i += size {
			s.write([]byte(sseStream[i:min(i+size, len(sseStream))]))
		}
		if got := s.result(); got != sseWant {
			t.Fatalf("chunk size %d: usage = %+v, want %+v", size, got, sseWant)
		}
	}
}

func TestSSEUsageAwkwardSplits(t *testing.T) {
	for _, cut := range []string{"event:", "event: message_", "data:", `"usage":{"input_`, "\r", "\n\n"} {
		for i := strings.Index(sseStream, cut); i >= 0 && i < len(sseStream); {
			at := i + len(cut)/2
			s := &sseUsage{}
			s.write([]byte(sseStream[:at]))
			s.write(nil)
			s.write([]byte(sseStream[at:]))
			if got := s.result(); got != sseWant {
				t.Fatalf("split at %d inside %q: usage = %+v", at, cut, got)
			}
			next := strings.Index(sseStream[i+1:], cut)
			if next < 0 {
				break
			}
			i += next + 1
		}
	}
}

func TestSSEUsageSkipsLongLines(t *testing.T) {
	s := &sseUsage{}
	s.write([]byte("event: content_block_delta\ndata: " + strings.Repeat("x", 3*maxSSELine) + "\n\n"))
	s.write([]byte(sseStream))
	if got := s.result(); got != sseWant {
		t.Errorf("usage = %+v, want %+v", got, sseWant)
	}
	if cap(s.line) > maxSSELine+4096 {
		t.Errorf("line buffer grew to %d", cap(s.line))
	}
	long := &sseUsage{}
	long.write([]byte("event: message_start\ndata: {\"message\":{\"model\":\"" + strings.Repeat("x", 2*maxSSELine) + "\"}}\n\n"))
	if got := long.result(); got.seen || got.model != "" {
		t.Errorf("oversized message_start parsed: %+v", got)
	}
}

func TestJSONUsage(t *testing.T) {
	body := `{"id":"msg_1","type":"message","model":"claude-haiku-4-5","content":[{"type":"tool_use","input":{"usage":{"input_tokens":999}}}],"usage":{"input_tokens":12,"output_tokens":34,"cache_creation_input_tokens":0,"cache_read_input_tokens":5}}`
	for _, size := range []int{1, 7, len(body)} {
		j := &jsonUsage{}
		for i := 0; i < len(body); i += size {
			j.write([]byte(body[i:min(i+size, len(body))]))
		}
		want := usage{model: "claude-haiku-4-5", u: metrics.Usage{Input: 12, Output: 34, CacheRead: 5}, seen: true}
		if got := j.result(); got != want {
			t.Errorf("chunk %d: usage = %+v, want %+v", size, got, want)
		}
	}
	over := &jsonUsage{}
	over.write([]byte(`{"usage":{"input_tokens":1},"pad":"` + strings.Repeat("x", maxJSONUsage) + `"}`))
	if got := over.result(); got.seen || over.buf != nil {
		t.Errorf("oversized body parsed or kept: %+v", got)
	}
}

func TestRequestModel(t *testing.T) {
	for in, want := range map[string]string{
		`{"model":"claude-opus-4-5","messages":[]}`:                       "claude-opus-4-5",
		` { "max_tokens": 10, "system": [{"text":"x"}], "model": "m-1" }`: "m-1",
		`{"messages":[{"content":"` + strings.Repeat("x", 100):            "",
		`{"model":`:   "",
		`[]`:          "",
		``:            "",
		`{"model":3}`: "",
	} {
		if got := requestModel([]byte(in)); got != want {
			t.Errorf("requestModel(%.40q) = %q, want %q", in, got, want)
		}
	}
}

type metricAuth struct{}

func (metricAuth) Authenticate(ctx context.Context, key string) (Principal, error) {
	switch key {
	case goodKey:
		return Principal{Subscriptions: []Subscription{subA}, Client: "ent-1\x00ns/sa", Role: "agents", ClientName: "ns/sa"}, nil
	case "sk-ccp-nosub":
		return Principal{}, ErrNoSubscription
	case "sk-ccp-down":
		return Principal{}, context.DeadlineExceeded
	case "sk-ccp-hang":
		<-ctx.Done()
		return Principal{}, fmt.Errorf("key lookup: %w", ctx.Err())
	}
	return Principal{}, ErrInvalidKey
}

func newMetricProxy(t *testing.T, upstream http.HandlerFunc) (*metrics.Metrics, string, *http.Client) {
	t.Helper()
	return newMetricProxyAt(t, "", upstream)
}

// newMetricProxyAt forwards to an upstream URL ending in basePath. The client
// it returns is the proxy server's own, closed with it.
func newMetricProxyAt(t *testing.T, basePath string, upstream http.HandlerFunc) (*metrics.Metrics, string, *http.Client) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	m := metrics.New()
	p, err := New(up.URL+basePath, metricAuth{}, stubTokens{}, slog.New(slog.DiscardHandler), Options{Metrics: m})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return m, srv.URL, srv.Client()
}

func TestStreamPassesThroughUnbufferedAndCountsUsage(t *testing.T) {
	split := strings.Index(sseStream, "event: content_block_start")
	first, rest := sseStream[:split], sseStream[split:]
	release := make(chan struct{})
	m, url, client := newMetricProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Anthropic-Ratelimit-Unified-5h-Utilization", "0.25")
		_, _ = io.WriteString(w, first)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		for i := 0; i < len(rest); i += 13 {
			_, _ = io.WriteString(w, rest[i:min(i+13, len(rest))])
			w.(http.Flusher).Flush()
		}
	})

	req, _ := http.NewRequest(http.MethodPost, url+"/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4-5","stream":true}`))
	req.Header.Set("X-Api-Key", goodKey)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got := make([]byte, len(first))
	readDone := make(chan error, 1)
	go func() { _, err := io.ReadFull(resp.Body, got); readDone <- err }()
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("message_start did not reach the client while upstream held the rest")
	}
	if string(got) != first {
		t.Fatalf("first bytes = %q, want %q", got, first)
	}
	if v := gaugeValue(t, m, "ccproxy_streams_in_flight"); v != 1 {
		t.Errorf("streams_in_flight during stream = %v, want 1", v)
	}
	close(release)
	tail, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got)+string(tail) != sseStream {
		t.Fatal("stream bytes changed in transit")
	}
	_ = resp.Body.Close()

	waitFor(t, func() bool { return counterValue(m, "ccproxy_requests_total") == 1 })
	want := `
# HELP ccproxy_tokens_total Tokens reported in upstream usage, by role, subscription alias, model family, client and type.
# TYPE ccproxy_tokens_total counter
ccproxy_tokens_total{client="ns/sa",model="claude-sonnet-4-5",role="agents",subscription="sub-a",type="cache_creation"} 100
ccproxy_tokens_total{client="ns/sa",model="claude-sonnet-4-5",role="agents",subscription="sub-a",type="cache_read"} 2000
ccproxy_tokens_total{client="ns/sa",model="claude-sonnet-4-5",role="agents",subscription="sub-a",type="input"} 25
ccproxy_tokens_total{client="ns/sa",model="claude-sonnet-4-5",role="agents",subscription="sub-a",type="output"} 15
# HELP ccproxy_requests_total Authenticated API requests by role, subscription alias, model family, status code and class.
# TYPE ccproxy_requests_total counter
ccproxy_requests_total{class="ok",model="claude-sonnet-4-5",role="agents",status="200",subscription="sub-a"} 1
# HELP ccproxy_streams_in_flight Event streams currently being relayed.
# TYPE ccproxy_streams_in_flight gauge
ccproxy_streams_in_flight 0
# HELP ccproxy_subscription_ratelimit_utilization Last anthropic-ratelimit-unified-*utilization header seen per subscription alias and window.
# TYPE ccproxy_subscription_ratelimit_utilization gauge
ccproxy_subscription_ratelimit_utilization{subscription="sub-a",window="5h"} 0.25
`
	if err := testutil.GatherAndCompare(m.Gatherer(), strings.NewReader(want),
		"ccproxy_tokens_total", "ccproxy_requests_total", "ccproxy_streams_in_flight", "ccproxy_subscription_ratelimit_utilization"); err != nil {
		t.Error(err)
	}
	assertNoSecretLabels(t, m)
}

func TestJSONResponseUsageAndRequestModelFallback(t *testing.T) {
	m, url, client := newMetricProxy(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("X-Fail") != "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"type":"error","error":{"type":"invalid_request_error","message":"bad"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"model":"claude-haiku-4-5-20251001","usage":{"input_tokens":3,"output_tokens":4}}`)
	})
	for _, c := range []struct {
		model string
		fail  bool
	}{{"claude-opus-4-1-20250805", false}, {"claude-opus-4-1-20250805", true}, {"claude-haiku-4-5", true}} {
		req, _ := http.NewRequest(http.MethodPost, url+"/v1/messages", strings.NewReader(`{"model":"`+c.model+`","messages":[]}`))
		req.Header.Set("X-Api-Key", goodKey)
		if c.fail {
			req.Header.Set("X-Fail", "1")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	waitFor(t, func() bool { return counterValue(m, "ccproxy_requests_total") == 3 })
	want := `
# HELP ccproxy_requests_total Authenticated API requests by role, subscription alias, model family, status code and class.
# TYPE ccproxy_requests_total counter
ccproxy_requests_total{class="client_error",model="claude-haiku-4-5",role="agents",status="400",subscription="sub-a"} 1
ccproxy_requests_total{class="client_error",model="other",role="agents",status="400",subscription="sub-a"} 1
ccproxy_requests_total{class="ok",model="claude-haiku-4-5",role="agents",status="200",subscription="sub-a"} 1
`
	if err := testutil.GatherAndCompare(m.Gatherer(), strings.NewReader(want), "ccproxy_requests_total"); err != nil {
		t.Error(err)
	}
	if got := counterValue(m, "ccproxy_tokens_total"); got != 7 {
		t.Errorf("tokens = %v, want 7", got)
	}
	assertNoSecretLabels(t, m)
}

func TestAuthRejectedReasons(t *testing.T) {
	m, url, client := newMetricProxy(t, func(http.ResponseWriter, *http.Request) {
		t.Error("rejected request reached upstream")
	})
	for _, key := range []string{"", "sk-ccp-bad", "sk-ccp-nosub", "sk-ccp-down"} {
		req, _ := http.NewRequest(http.MethodPost, url+"/v1/messages", strings.NewReader(`{}`))
		if key != "" {
			req.Header.Set("X-Api-Key", key)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	want := `
# HELP ccproxy_auth_rejected_total API requests refused before forwarding, by reason.
# TYPE ccproxy_auth_rejected_total counter
ccproxy_auth_rejected_total{reason="invalid"} 1
ccproxy_auth_rejected_total{reason="missing"} 1
ccproxy_auth_rejected_total{reason="no_subscription"} 1
ccproxy_auth_rejected_total{reason="unavailable"} 1
`
	if err := testutil.GatherAndCompare(m.Gatherer(), strings.NewReader(want), "ccproxy_auth_rejected_total"); err != nil {
		t.Error(err)
	}
	if got := counterValue(m, "ccproxy_requests_total"); got != 0 {
		t.Errorf("requests_total = %v, want 0 for rejected requests", got)
	}
}

func TestClientGoneDuringAuthNotRejected(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("request reached upstream")
	}))
	defer up.Close()
	m := metrics.New()
	p, err := New(up.URL, metricAuth{}, stubTokens{}, slog.New(slog.DiscardHandler), Options{Metrics: m})
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		p.ServeHTTP(w, r)
	}))
	ctx, cancel := context.WithCancel(t.Context())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/messages", nil)
	req.Header.Set("X-Api-Key", "sk-ccp-hang")
	errc := make(chan error, 1)
	go func() {
		resp, err := srv.Client().Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		errc <- err
	}()
	<-entered
	cancel()
	if err := <-errc; err == nil {
		t.Error("request succeeded, want it cancelled")
	}
	srv.Close()
	if got := counterValue(m, "ccproxy_auth_rejected_total"); got != 0 {
		t.Errorf("auth_rejected_total = %v, want 0 when the client went away", got)
	}
}

func TestRequestModelsCannotFillModelCap(t *testing.T) {
	m, url, client := newMetricProxy(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if requestModel(body) != "claude-sonnet-4-5" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"type":"error","error":{"type":"not_found_error","message":"model"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"model":"claude-sonnet-4-5-20250929","usage":{"input_tokens":1,"output_tokens":1}}`)
	})
	send := func(model string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, url+"/v1/messages", strings.NewReader(`{"model":"`+model+`"}`))
		req.Header.Set("X-Api-Key", goodKey)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	for i := range metrics.MaxModels {
		send(fmt.Sprintf("claude-opus-%d-%d", i/10+1, i%10))
	}
	send("claude-sonnet-4-5")
	waitFor(t, func() bool { return counterValue(m, "ccproxy_requests_total") == metrics.MaxModels+1 })
	if got := counterMatch(m, "ccproxy_requests_total", map[string]string{"model": "claude-sonnet-4-5", "status": "200"}); got != 1 {
		t.Error("real model lost its label after rejected made-up ones")
	}
	if got := counterMatch(m, "ccproxy_requests_total", map[string]string{"model": metrics.Other, "status": "404"}); got != metrics.MaxModels {
		t.Errorf("rejected made-up models labelled other = %v, want %d", got, metrics.MaxModels)
	}
}

func TestStreamErrorEventIsUpstreamError(t *testing.T) {
	m, url, client := newMetricProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, sseStream[:strings.Index(sseStream, "event: content_block_start")])
		_, _ = io.WriteString(w, "event: error\n"+`data: {"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`+"\n\n")
	})
	req, _ := http.NewRequest(http.MethodPost, url+"/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4-5"}`))
	req.Header.Set("X-Api-Key", goodKey)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	waitFor(t, func() bool { return counterValue(m, "ccproxy_requests_total") == 1 })
	if got := counterMatch(m, "ccproxy_requests_total", map[string]string{"class": metrics.ClassUpstreamError, "status": "200"}); got != 1 {
		t.Error("stream ending after an error event not counted as upstream_error")
	}
}

func TestCooldownAndFailoverMetricsUseAliases(t *testing.T) {
	m := metrics.New()
	pl := newPool(t, Options{Metrics: m}, func(w http.ResponseWriter, token string) {
		w.Header().Set("Content-Type", "application/json")
		if token == tokenOf(order()[0]) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"type":"error"}`)
			return
		}
		_, _ = io.WriteString(w, `{"model":"claude-opus-4-5","usage":{"input_tokens":1,"output_tokens":2}}`)
	})
	if code, _, _ := pl.post(t, `{"model":"claude-opus-4-5"}`); code != http.StatusOK {
		t.Fatalf("status = %d, want the retry's 200", code)
	}
	waitFor(t, func() bool { return counterValue(m, "ccproxy_requests_total") == 1 })
	second := order()[1].Alias
	if got := counterMatch(m, "ccproxy_requests_total", map[string]string{"subscription": second}); got != 1 {
		t.Errorf("request not counted against the retry target %q", second)
	}
	mfs, err := m.Gatherer().Gather()
	if err != nil {
		t.Fatal(err)
	}
	var cooled bool
	for _, mf := range mfs {
		if mf.GetName() != "ccproxy_subscription_cooldown_seconds" {
			continue
		}
		for _, s := range mf.GetMetric() {
			if s.GetLabel()[0].GetValue() == order()[0].Alias && s.GetGauge().GetValue() > 0 {
				cooled = true
			}
		}
	}
	if !cooled {
		t.Error("cooldown gauge not set for the cooled subscription")
	}
	assertNoSecretLabels(t, m)
}

func TestClientCancelledMidStream(t *testing.T) {
	started := make(chan struct{})
	m, url, client := newMetricProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, sseStream[:strings.Index(sseStream, "event: content_block_start")])
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(t.Context())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+"/v1/messages", strings.NewReader(`{"model":"claude-opus-4-5"}`))
	req.Header.Set("X-Api-Key", goodKey)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	<-started
	_, _ = bufio.NewReader(resp.Body).ReadString('\n')
	cancel()
	_ = resp.Body.Close()
	waitFor(t, func() bool { return counterValue(m, "ccproxy_requests_total") == 1 })
	if got := counterMatch(m, "ccproxy_requests_total", map[string]string{"class": metrics.ClassCancelled}); got != 1 {
		t.Error("cut stream not counted as cancelled")
	}
	if got := counterValue(m, "ccproxy_tokens_total"); got != 2126 {
		t.Errorf("tokens = %v, want message_start's 2126", got)
	}
	if v := gaugeValue(t, m, "ccproxy_streams_in_flight"); v != 0 {
		t.Errorf("streams_in_flight = %v after the stream ended", v)
	}
}

// assertNoSecretLabels fails if any label value holds a subscription name, a
// token, a key or a session id.
func assertNoSecretLabels(t *testing.T, m *metrics.Metrics) {
	t.Helper()
	mfs, err := m.Gatherer().Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		for _, s := range mf.GetMetric() {
			for _, l := range s.GetLabel() {
				v := l.GetValue()
				for _, secret := range []string{subName, otherName, upstreamTok, otherTok, goodKey, session, "@", "ent-1", "sk-"} {
					if strings.Contains(v, secret) {
						t.Errorf("%s{%s=%q} holds %q", mf.GetName(), l.GetName(), v, secret)
					}
				}
			}
		}
	}
}

func counterValue(m *metrics.Metrics, name string) float64 {
	return counterMatch(m, name, nil)
}

func gaugeValue(t *testing.T, m *metrics.Metrics, name string) float64 {
	t.Helper()
	mfs, err := m.Gatherer().Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == name && len(mf.GetMetric()) == 1 {
			return mf.GetMetric()[0].GetGauge().GetValue()
		}
	}
	t.Fatalf("no gauge %s", name)
	return 0
}

// counterMatch sums the series of name whose labels match.
func counterMatch(m *metrics.Metrics, name string, match map[string]string) float64 {
	mfs, _ := m.Gatherer().Gather()
	var sum float64
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
	series:
		for _, s := range mf.GetMetric() {
			for _, l := range s.GetLabel() {
				if want, ok := match[l.GetName()]; ok && want != l.GetValue() {
					continue series
				}
			}
			sum += s.GetCounter().GetValue()
		}
	}
	return sum
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 5s")
		}
	}
}

func TestUpstreamCutMidStreamIsUpstreamError(t *testing.T) {
	m, url, client := newMetricProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, sseStream[:strings.Index(sseStream, "event: content_block_start")])
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	req, _ := http.NewRequest(http.MethodPost, url+"/v1/messages", strings.NewReader(`{"model":"claude-opus-4-5"}`))
	req.Header.Set("X-Api-Key", goodKey)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	waitFor(t, func() bool { return counterValue(m, "ccproxy_requests_total") == 1 })
	if got := counterMatch(m, "ccproxy_requests_total", map[string]string{"class": metrics.ClassUpstreamError, "status": "200"}); got != 1 {
		t.Error("stream cut by the upstream not counted as upstream_error")
	}
}

func TestGzipAskingClientIsMetered(t *testing.T) {
	const body = `{"model":"claude-haiku-4-5-20251001","usage":{"input_tokens":3,"output_tokens":4}}`
	m, url, client := newMetricProxy(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			_, _ = io.WriteString(w, body)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, body)
		_ = zw.Close()
	})
	req, _ := http.NewRequest(http.MethodPost, url+"/v1/messages", strings.NewReader(`{"model":"claude-opus-4-1","messages":[]}`))
	req.Header.Set("X-Api-Key", goodKey)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" || string(got) != body {
		t.Fatalf("client got Content-Encoding %q body %q, want the plain body", ce, got)
	}
	waitFor(t, func() bool { return counterValue(m, "ccproxy_requests_total") == 1 })
	if got := counterMatch(m, "ccproxy_tokens_total", map[string]string{"model": "claude-haiku-4-5"}); got != 7 {
		t.Errorf("tokens{model=claude-haiku-4-5} = %v, want 7", got)
	}
}

func TestUpstreamBasePathIsMetered(t *testing.T) {
	m, url, client := newMetricProxyAt(t, "/anthropic", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path != "/anthropic/v1/messages" {
			t.Errorf("upstream path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"claude-haiku-4-5","usage":{"input_tokens":3,"output_tokens":4}}`)
	})
	req, _ := http.NewRequest(http.MethodPost, url+"/v1/messages", strings.NewReader(`{"model":"claude-haiku-4-5"}`))
	req.Header.Set("X-Api-Key", goodKey)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	waitFor(t, func() bool { return counterValue(m, "ccproxy_requests_total") == 1 })
	if got := counterValue(m, "ccproxy_tokens_total"); got != 7 {
		t.Errorf("tokens = %v, want 7", got)
	}
}

func TestLateRequestBodyStreamCountedOK(t *testing.T) {
	split := strings.Index(sseStream, "event: content_block_start")
	first, rest := sseStream[:split], sseStream[split:]
	const reqBody = `{"model":"claude-sonnet-4-5","stream":true}`
	m, url, client := newMetricProxy(t, func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).EnableFullDuplex()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, first)
		w.(http.Flusher).Flush()
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != reqBody {
			t.Errorf("upstream read body %q, %v", b, err)
			return
		}
		_, _ = io.WriteString(w, rest)
	})
	pr, pw := io.Pipe()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+"/v1/messages", pr)
	req.Header.Set("X-Api-Key", goodKey)
	gotFirst := make(chan struct{})
	go func() {
		_, _ = io.WriteString(pw, reqBody[:10])
		select {
		case <-gotFirst:
		case <-ctx.Done():
			_ = pw.CloseWithError(ctx.Err())
			return
		}
		_, _ = io.WriteString(pw, reqBody[10:])
		_ = pw.Close()
	}()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got := make([]byte, len(first))
	if _, err := io.ReadFull(resp.Body, got); err != nil {
		t.Fatal(err)
	}
	close(gotFirst)
	tail, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got)+string(tail) != sseStream {
		t.Fatal("stream bytes changed in transit")
	}
	waitFor(t, func() bool { return counterValue(m, "ccproxy_requests_total") == 1 })
	if got := counterMatch(m, "ccproxy_requests_total", map[string]string{"class": metrics.ClassOK}); got != 1 {
		t.Error("relayed stream not counted as ok")
	}
}

func TestStoppedStreamClass(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		cancel  bool
		eof     bool
		errored bool
		want    string
	}{
		{"client write failed", nil, false, false, false, metrics.ClassCancelled},
		{"upstream cut", io.ErrUnexpectedEOF, false, false, false, metrics.ClassUpstreamError},
		{"read cancelled", context.Canceled, false, false, false, metrics.ClassCancelled},
		{"client gone", io.ErrUnexpectedEOF, true, false, false, metrics.ClassCancelled},
		{"complete", nil, false, true, false, metrics.ClassOK},
		{"error event, then client disconnects", nil, true, false, true, metrics.ClassUpstreamError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := metrics.New()
			p := &Proxy{opts: Options{Metrics: m}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/messages", nil)
			o := &observation{meter: &meter{sink: &sseUsage{u: usage{errored: tc.errored}}, sse: true, eof: tc.eof, err: tc.err}}
			p.observe(r, &trackingWriter{status: http.StatusOK}, o, time.Now())
			if got := counterMatch(m, "ccproxy_requests_total", map[string]string{"class": tc.want}); got != 1 {
				t.Errorf("not counted as %s", tc.want)
			}
		})
	}
}

func TestRequestWithoutModelLabelledNone(t *testing.T) {
	m, url, client := newMetricProxy(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"type":"error","error":{"type":"invalid_request_error","message":"model: Field required"}}`)
	})
	req, _ := http.NewRequest(http.MethodPost, url+"/v1/messages", strings.NewReader(`{"messages":[]}`))
	req.Header.Set("X-Api-Key", goodKey)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	waitFor(t, func() bool { return counterValue(m, "ccproxy_requests_total") == 1 })
	if got := counterMatch(m, "ccproxy_requests_total", map[string]string{"model": metrics.None}); got != 1 {
		t.Error(`request without a model not labelled model="none"`)
	}
}

func TestNoTokenIsUnavailable(t *testing.T) {
	m := metrics.New()
	p, err := New("http://127.0.0.1:1", metricAuth{}, stubTokens{err: errors.New("vault down")}, slog.New(slog.DiscardHandler), Options{Metrics: m})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4-5"}`))
	req.Header.Set("X-Api-Key", goodKey)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if got := counterMatch(m, "ccproxy_requests_total", map[string]string{"class": metrics.ClassUnavailable, "status": "503"}); got != 1 {
		t.Error("request with no token not counted as unavailable")
	}
}

func TestCostFromJSONAndStream(t *testing.T) {
	const stream = "event: message_start\n" +
		`data: {"type":"message_start","message":{"model":"claude-opus-4-8","usage":{"input_tokens":1000,"cache_creation_input_tokens":3000,"cache_creation":{"ephemeral_5m_input_tokens":1000,"ephemeral_1h_input_tokens":2000},"cache_read_input_tokens":10000,"output_tokens":1}}}` + "\n\n" +
		"event: message_delta\n" +
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":500}}` + "\n\n" +
		"event: message_stop\n" + `data: {"type":"message_stop"}` + "\n\n"
	const body = `{"model":"claude-fable-5-2","usage":{"input_tokens":200,"cache_creation_input_tokens":400,"cache_read_input_tokens":1000,"output_tokens":100}}`
	m, url, client := newMetricProxy(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Header.Get("X-Stream") != "" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, stream)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	})
	for _, s := range []bool{true, false} {
		req, _ := http.NewRequest(http.MethodPost, url+"/v1/messages", strings.NewReader(`{"messages":[]}`))
		req.Header.Set("X-Api-Key", goodKey)
		if s {
			req.Header.Set("X-Stream", "1")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	waitFor(t, func() bool { return counterValue(m, "ccproxy_requests_total") == 2 })
	for model, want := range map[string]float64{"claude-opus-4-8": 0.04875, "claude-fable-5-2": 0.0098} {
		match := map[string]string{"model": model, "role": "agents", "subscription": "sub-a", "client": "ns/sa"}
		if got := counterMatch(m, "ccproxy_cost_usd_total", match); math.Abs(got-want) > 1e-12 {
			t.Errorf("%s cost = %v, want %v", model, got, want)
		}
	}
	if got := counterValue(m, "ccproxy_cost_unpriced_tokens_total"); got != 0 {
		t.Errorf("unpriced tokens = %v, want 0", got)
	}
}
