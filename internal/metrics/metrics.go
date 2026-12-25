// Package metrics holds ccproxy's Prometheus collectors. Every label value is
// drawn from a bounded set: roles and subscription aliases (never names),
// normalised model families, status codes, fixed classes and a capped set of
// client identities.
package metrics

import (
	"context"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const ns = "ccproxy"

// Request classes.
const (
	ClassOK            = "ok"
	ClassClientError   = "client_error"
	ClassAuth          = "auth"
	ClassRateLimited   = "rate_limited"
	ClassUpstreamError = "upstream_error"
	ClassUnavailable   = "unavailable"
	ClassCancelled     = "cancelled"
)

// Key cache results.
const (
	CacheHit      = "hit"
	CacheMiss     = "miss"
	CacheStale    = "stale"
	CacheNegative = "negative"
)

// Auth rejection reasons.
const (
	RejectMissing        = "missing"
	RejectInvalid        = "invalid"
	RejectUnavailable    = "unavailable"
	RejectNoSubscription = "no_subscription"
)

// Other replaces a label value outside its allowed set; None marks one that
// is not known, such as the subscription of a request that never got one.
const (
	Other = "other"
	None  = "none"
)

// MaxClients caps the distinct client label values per process.
const MaxClients = 200

const maxWindows = 16

// MaxModels caps the distinct model label values per process.
const MaxModels = 32

// UnifiedPrefix starts the upstream's subscription rate-limit headers.
const UnifiedPrefix = "anthropic-ratelimit-unified-"

var (
	identifierRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	clientRE     = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
	windowRE     = regexp.MustCompile(`^[a-z0-9_]{1,16}$`)
)

// Metrics records ccproxy's metrics into its own registry. A nil *Metrics
// records nothing, so components work without one.
type Metrics struct {
	reg *prometheus.Registry

	requests     *prometheus.CounterVec
	tokens       *prometheus.CounterVec
	cost         *prometheus.CounterVec
	unpriced     *prometheus.CounterVec
	duration     *prometheus.HistogramVec
	ttfb         *prometheus.HistogramVec
	streams      prometheus.Gauge
	keysIssued   *prometheus.CounterVec
	keysActive   *prometheus.GaugeVec
	keyCache     *prometheus.CounterVec
	authRejected *prometheus.CounterVec
	rlUtil       *prometheus.GaugeVec
	rlRemaining  *prometheus.GaugeVec
	rlReset      *prometheus.GaugeVec
	tokenExpiry  *prometheus.GaugeVec
	dbErrors     prometheus.Counter
	vaultErrors  *prometheus.CounterVec

	clients *capped
	windows *capped
	models  *capped
	cool    atomic.Pointer[func() map[string]time.Duration]
	pricing atomic.Pointer[Pricing]

	mu          sync.Mutex
	activeRoles map[string]bool
	expirySubs  map[string]bool
}

// New returns Metrics registered in a fresh registry with the Go runtime and
// process collectors.
func New() *Metrics {
	byRequest := []string{"role", "subscription", "model"}
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns, Name: "requests_total",
			Help: "Authenticated API requests by role, subscription alias, model family, status code and class.",
		}, []string{"role", "subscription", "model", "status", "class"}),
		tokens: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns, Name: "tokens_total",
			Help: "Tokens reported in upstream usage, by role, subscription alias, model family, client and type.",
		}, []string{"role", "subscription", "model", "client", "type"}),
		cost: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns, Name: "cost_usd_total",
			Help: "Estimated USD cost of upstream usage at API list prices, by role, subscription alias, model family and client. An API-equivalent estimate: subscriptions are not billed per token.",
		}, []string{"role", "subscription", "model", "client"}),
		unpriced: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns, Name: "cost_unpriced_tokens_total",
			Help: "Tokens of responses whose model has no price, so are missing from cost_usd_total, by model family.",
		}, []string{"model"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: ns, Name: "request_duration_seconds",
			Help:    "Time from receiving an authenticated request to the end of its response.",
			Buckets: []float64{.1, .25, .5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600, 1200},
		}, byRequest),
		ttfb: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: ns, Name: "time_to_first_byte_seconds",
			Help:    "Time from receiving an authenticated request to the first response byte sent to the client.",
			Buckets: []float64{.05, .1, .25, .5, 1, 2, 5, 10, 30, 60, 120, 300, 600},
		}, byRequest),
		streams: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: ns, Name: "streams_in_flight",
			Help: "Event streams currently being relayed.",
		}),
		keysIssued: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns, Name: "keys_issued_total",
			Help: "Virtual keys issued by key exchange, by role.",
		}, []string{"role"}),
		keysActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: ns, Name: "keys_active",
			Help: "Unrevoked, unexpired keys in the store by role; every replica reports the same count.",
		}, []string{"role"}),
		keyCache: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns, Name: "key_cache_total",
			Help: "Key checks by cache result: hit, miss, stale or negative.",
		}, []string{"result"}),
		authRejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns, Name: "auth_rejected_total",
			Help: "API requests refused before forwarding, by reason.",
		}, []string{"reason"}),
		rlUtil: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: ns, Name: "subscription_ratelimit_utilization",
			Help: "Last anthropic-ratelimit-unified-*utilization header seen per subscription alias and window.",
		}, []string{"subscription", "window"}),
		rlRemaining: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: ns, Name: "subscription_ratelimit_remaining",
			Help: "Last anthropic-ratelimit-unified-*remaining header seen per subscription alias and window.",
		}, []string{"subscription", "window"}),
		rlReset: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: ns, Name: "subscription_ratelimit_reset_timestamp_seconds",
			Help: "Last anthropic-ratelimit-unified-*reset header seen per subscription alias and window, as Unix seconds.",
		}, []string{"subscription", "window"}),
		tokenExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: ns, Name: "subscription_token_expiry_timestamp_seconds",
			Help: "Setup-token expiry recorded for each subscription alias, as Unix seconds.",
		}, []string{"subscription"}),
		dbErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: ns, Name: "db_errors_total",
			Help: "Failed database calls and opens.",
		}),
		vaultErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns, Name: "vault_refresh_errors_total",
			Help: "Failed Vault logins and secret refreshes, by reason.",
		}, []string{"reason"}),
		clients:     newCapped(MaxClients),
		windows:     newCapped(maxWindows),
		models:      newCapped(MaxModels),
		activeRoles: map[string]bool{},
		expirySubs:  map[string]bool{},
	}
	p := DefaultPricing()
	m.pricing.Store(&p)
	m.reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.requests, m.tokens, m.cost, m.unpriced, m.duration, m.ttfb, m.streams, m.keysIssued, m.keysActive,
		m.keyCache, m.authRejected, m.rlUtil, m.rlRemaining, m.rlReset, m.tokenExpiry,
		m.dbErrors, m.vaultErrors, cooldownCollector{m},
	)
	return m
}

// Gatherer exposes the registry, for tests and the handler.
func (m *Metrics) Gatherer() prometheus.Gatherer { return m.reg }

// Handler serves the registry in the Prometheus exposition format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

// Request is one authenticated request's outcome.
type Request struct {
	Role         string
	Subscription string
	Model        string
	Status       int
	Class        string
	Duration     time.Duration
	// TTFB is zero when nothing reached the client.
	TTFB time.Duration
}

// ObserveRequest records a request's count, duration and time to first byte.
func (m *Metrics) ObserveRequest(r Request) {
	if m == nil {
		return
	}
	role, sub, model := Identifier(r.Role), Identifier(r.Subscription), m.Model(r.Model)
	m.requests.WithLabelValues(role, sub, model, status(r.Status), class(r.Class)).Inc()
	m.duration.WithLabelValues(role, sub, model).Observe(r.Duration.Seconds())
	if r.TTFB > 0 {
		m.ttfb.WithLabelValues(role, sub, model).Observe(r.TTFB.Seconds())
	}
}

// Usage is the token usage of one response. CacheCreation is the total of
// cache write tokens; CacheWrite5m and CacheWrite1h are its breakdown by
// cache lifetime, when the upstream reports one.
type Usage struct {
	Input         int64
	Output        int64
	CacheCreation int64
	CacheRead     int64
	CacheWrite5m  int64
	CacheWrite1h  int64
}

func (u Usage) nonNegative() Usage {
	return Usage{
		Input: max(u.Input, 0), Output: max(u.Output, 0), CacheCreation: max(u.CacheCreation, 0),
		CacheRead: max(u.CacheRead, 0), CacheWrite5m: max(u.CacheWrite5m, 0), CacheWrite1h: max(u.CacheWrite1h, 0),
	}
}

func (u Usage) cacheWrites() int64 { return max(u.CacheCreation, u.CacheWrite5m+u.CacheWrite1h) }

func (u Usage) total() int64 { return u.Input + u.Output + u.cacheWrites() + u.CacheRead }

// SetPricing replaces the prices AddTokens estimates cost with.
func (m *Metrics) SetPricing(p Pricing) {
	if m != nil {
		m.pricing.Store(&p)
	}
}

// AddTokens records u, and its estimated cost, against the request's labels.
func (m *Metrics) AddTokens(role, subscription, model, client string, u Usage) {
	if m == nil {
		return
	}
	l := []string{Identifier(role), Identifier(subscription), m.Model(model), m.Client(client)}
	if price, ok := (*m.pricing.Load())[Model(model)]; ok {
		if c := price.Cost(u); c > 0 {
			m.cost.WithLabelValues(l...).Add(c)
		}
	} else if n := u.nonNegative().total(); n > 0 {
		m.unpriced.WithLabelValues(l[2]).Add(float64(n))
	}
	for _, t := range []struct {
		typ string
		n   int64
	}{{"input", u.Input}, {"output", u.Output}, {"cache_creation", u.CacheCreation}, {"cache_read", u.CacheRead}} {
		if t.n > 0 {
			m.tokens.WithLabelValues(append(l, t.typ)...).Add(float64(t.n))
		}
	}
}

// StreamStarted and StreamEnded track streams_in_flight.
func (m *Metrics) StreamStarted() {
	if m != nil {
		m.streams.Inc()
	}
}

// StreamEnded ends a stream StreamStarted counted.
func (m *Metrics) StreamEnded() {
	if m != nil {
		m.streams.Dec()
	}
}

// KeyIssued counts a key issued under role.
func (m *Metrics) KeyIssued(role string) {
	if m != nil {
		m.keysIssued.WithLabelValues(Identifier(role)).Inc()
	}
}

// SetKeysActive replaces the active key counts; roles missing from counts are dropped.
func (m *Metrics) SetKeysActive(counts map[string]int64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	next := map[string]bool{}
	for role, n := range counts {
		r := Identifier(role)
		next[r] = true
		m.keysActive.WithLabelValues(r).Set(float64(n))
	}
	for r := range m.activeRoles {
		if !next[r] {
			m.keysActive.DeleteLabelValues(r)
		}
	}
	m.activeRoles = next
}

// KeyCache counts a key check by cache result.
func (m *Metrics) KeyCache(result string) {
	if m != nil {
		m.keyCache.WithLabelValues(result).Inc()
	}
}

// AuthRejected counts a request refused before forwarding.
func (m *Metrics) AuthRejected(reason string) {
	if m != nil {
		m.authRejected.WithLabelValues(reason).Inc()
	}
}

// DBError counts a failed database call.
func (m *Metrics) DBError() {
	if m != nil {
		m.dbErrors.Inc()
	}
}

// VaultRefreshError counts a failed Vault login or refresh by reason.
func (m *Metrics) VaultRefreshError(reason string) {
	if m != nil {
		m.vaultErrors.WithLabelValues(reason).Inc()
	}
}

// SetTokenExpiry replaces the setup-token expiry gauges, keyed by alias;
// aliases missing from expiries are dropped.
func (m *Metrics) SetTokenExpiry(expiries map[string]time.Time) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	next := map[string]bool{}
	for alias, t := range expiries {
		a := Identifier(alias)
		next[a] = true
		m.tokenExpiry.WithLabelValues(a).Set(float64(t.Unix()))
	}
	for a := range m.expirySubs {
		if !next[a] {
			m.tokenExpiry.DeleteLabelValues(a)
		}
	}
	m.expirySubs = next
}

// SetCooldownSource sets the function the cooldown gauge reads at each
// scrape: remaining cooldown by subscription alias.
func (m *Metrics) SetCooldownSource(f func() map[string]time.Duration) {
	if m != nil {
		m.cool.Store(&f)
	}
}

// RateLimit records the unified rate-limit headers of a response from the
// subscription alias. A header named <prefix><field> or
// <prefix><window>-<field>, with field utilization, remaining or reset, sets
// that window's gauge; the first form is window "overall".
func (m *Metrics) RateLimit(subscription string, h http.Header) {
	if m == nil {
		return
	}
	sub := Identifier(subscription)
	for k, vs := range h {
		lk := strings.ToLower(k)
		rest, ok := strings.CutPrefix(lk, UnifiedPrefix)
		if !ok || len(vs) == 0 {
			continue
		}
		g, window := m.rateLimitGauge(rest)
		if g == nil {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(vs[0]), 64)
		if err != nil {
			continue
		}
		g.WithLabelValues(sub, window).Set(v)
	}
}

func (m *Metrics) rateLimitGauge(rest string) (*prometheus.GaugeVec, string) {
	for _, f := range []struct {
		name string
		g    *prometheus.GaugeVec
	}{{"utilization", m.rlUtil}, {"remaining", m.rlRemaining}, {"reset", m.rlReset}} {
		if rest == f.name {
			return f.g, "overall"
		}
		w, ok := strings.CutSuffix(rest, "-"+f.name)
		if !ok || !windowRE.MatchString(w) {
			continue
		}
		if w = m.windows.value(w); w == Other {
			return nil, ""
		}
		return f.g, w
	}
	return nil, ""
}

// Client returns c as a label value: itself while fewer than MaxClients
// distinct values have been seen, else Other.
func (m *Metrics) Client(c string) string {
	if c == "" {
		return None
	}
	if !clientRE.MatchString(c) {
		return Other
	}
	return m.clients.value(c)
}

// Identifier returns s if it is a role name or subscription alias, None if
// empty, else Other, so a subscription name (which may be an email) can never
// become a label.
func Identifier(s string) string {
	switch {
	case s == "":
		return None
	case identifierRE.MatchString(s):
		return s
	}
	return Other
}

// Model returns id normalised by Model as a label value: itself while fewer
// than MaxModels distinct values have been seen, else Other.
func (m *Metrics) Model(id string) string {
	if id == None || id == Other {
		return id
	}
	v := Model(id)
	if v == None || v == Other {
		return v
	}
	return m.models.value(v)
}

// KnownModel is Model for an id the upstream has not confirmed, such as one
// from a request body: it never admits a new value, so unknown ids give Other.
func (m *Metrics) KnownModel(id string) string {
	v := Model(id)
	if m == nil || v == None || v == Other {
		return v
	}
	return m.models.lookup(v)
}

var modelFamilies = map[string]bool{"opus": true, "sonnet": true, "haiku": true, "fable": true}

// Model normalises a model id to its family and version, such as
// claude-sonnet-4-5 for claude-sonnet-4-5-20250929 or claude-3-5-haiku for
// claude-3-5-haiku-latest. Ids of other families give Other, an empty one None.
func Model(id string) string {
	if id == "" {
		return None
	}
	id = strings.ToLower(strings.TrimSpace(id))
	if i := strings.IndexByte(id, '['); i >= 0 {
		id = id[:i]
	}
	t := strings.Split(id, "-")
	if len(t) < 3 || t[0] != "claude" {
		return Other
	}
	if modelFamilies[t[1]] {
		if !digit(t[2], 1) {
			return Other
		}
		out := "claude-" + t[1] + "-" + t[2]
		if len(t) > 3 && digit(t[3], 0) {
			out += "-" + t[3]
		}
		return out
	}
	if !digit(t[1], 1) {
		return Other
	}
	ver, i := t[1], 2
	if digit(t[2], 0) {
		ver, i = ver+"-"+t[2], 3
	}
	if i >= len(t) || !modelFamilies[t[i]] {
		return Other
	}
	return "claude-" + ver + "-" + t[i]
}

func digit(s string, lowest byte) bool {
	return len(s) == 1 && s[0] >= '0'+lowest && s[0] <= '9'
}

func status(code int) string {
	if code < 100 || code > 599 {
		return "0"
	}
	return strconv.Itoa(code)
}

func class(c string) string {
	switch c {
	case ClassOK, ClassClientError, ClassAuth, ClassRateLimited, ClassUpstreamError, ClassUnavailable, ClassCancelled:
		return c
	}
	return Other
}

// Class maps a status code sent to the client to its class.
func Class(code int) string {
	switch {
	case code == 0:
		return ClassCancelled
	case code < 400:
		return ClassOK
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return ClassAuth
	case code == http.StatusTooManyRequests:
		return ClassRateLimited
	case code < 500:
		return ClassClientError
	}
	return ClassUpstreamError
}

// capped admits up to max distinct values, then maps new ones to Other.
type capped struct {
	max  int
	mu   sync.Mutex
	seen map[string]bool
}

func newCapped(n int) *capped { return &capped{max: n, seen: map[string]bool{}} }

func (c *capped) value(s string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen[s] {
		return s
	}
	if len(c.seen) >= c.max {
		return Other
	}
	c.seen[s] = true
	return s
}

func (c *capped) lookup(s string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen[s] {
		return s
	}
	return Other
}

var cooldownDesc = prometheus.NewDesc(ns+"_subscription_cooldown_seconds",
	"Seconds left of this replica's cooldown of each subscription alias it has cooled; 0 once over.",
	[]string{"subscription"}, nil)

type cooldownCollector struct{ m *Metrics }

func (c cooldownCollector) Describe(ch chan<- *prometheus.Desc) { ch <- cooldownDesc }

func (c cooldownCollector) Collect(ch chan<- prometheus.Metric) {
	f := c.m.cool.Load()
	if f == nil {
		return
	}
	for alias, d := range (*f)() {
		if Identifier(alias) == alias {
			ch <- prometheus.MustNewConstMetric(cooldownDesc, prometheus.GaugeValue, max(d, 0).Seconds(), alias)
		}
	}
}

// Serve serves /metrics from m on ln until ctx is done.
func Serve(ctx context.Context, ln net.Listener, m *Metrics) error {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler())
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	stop := context.AfterFunc(ctx, func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	})
	defer stop()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
