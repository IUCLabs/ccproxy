package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/IUCLabs/ccproxy/internal/metrics"
)

const (
	// maxSSELine bounds a buffered event or data line; longer ones are skipped.
	maxSSELine = 64 << 10
	// maxJSONUsage bounds the copy of a JSON response kept to read its usage.
	maxJSONUsage = 1 << 20
	// modelPrefix is how much of a request body is kept to find its model.
	modelPrefix = 4 << 10
)

type wireUsage struct {
	InputTokens   *int64 `json:"input_tokens"`
	OutputTokens  *int64 `json:"output_tokens"`
	CacheCreation *int64 `json:"cache_creation_input_tokens"`
	CacheRead     *int64 `json:"cache_read_input_tokens"`
	CacheSplit    *struct {
		Ephemeral5m *int64 `json:"ephemeral_5m_input_tokens"`
		Ephemeral1h *int64 `json:"ephemeral_1h_input_tokens"`
	} `json:"cache_creation"`
}

// usage accumulates a response's model and token usage. Later reports
// replace earlier ones field by field, as message_delta counts are cumulative.
type usage struct {
	model string
	u     metrics.Usage
	seen  bool
	// errored is set when a stream carried an error event.
	errored bool
}

func (u *usage) merge(model string, w *wireUsage) {
	if model != "" {
		u.model = model
	}
	if w == nil {
		return
	}
	u.seen = true
	type field struct{ src, dst *int64 }
	fields := []field{{w.InputTokens, &u.u.Input}, {w.OutputTokens, &u.u.Output}, {w.CacheCreation, &u.u.CacheCreation}, {w.CacheRead, &u.u.CacheRead}}
	if c := w.CacheSplit; c != nil {
		fields = append(fields, field{c.Ephemeral5m, &u.u.CacheWrite5m}, field{c.Ephemeral1h, &u.u.CacheWrite1h})
	}
	for _, f := range fields {
		if f.src != nil {
			*f.dst = *f.src
		}
	}
}

// usageSink reads usage from response bytes as they pass.
type usageSink interface {
	write(p []byte)
	result() usage
}

// sseUsage reads usage from message_start and message_delta events. It keeps
// only the current line, and only while it may matter.
type sseUsage struct {
	line  []byte
	skip  bool
	event string
	u     usage
}

func (s *sseUsage) write(p []byte) {
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		seg := p
		if i >= 0 {
			seg = p[:i]
		}
		if !s.skip {
			if len(s.line)+len(seg) > maxSSELine {
				s.skip, s.line = true, s.line[:0]
			} else {
				s.line = append(s.line, seg...)
				if len(s.line) >= len("event:") && !s.wanted() {
					s.skip, s.line = true, s.line[:0]
				}
			}
		}
		if i < 0 {
			return
		}
		if !s.skip {
			s.handle(bytes.TrimSuffix(s.line, []byte("\r")))
		}
		s.line, s.skip = s.line[:0], false
		p = p[i+1:]
	}
}

func (s *sseUsage) interesting() bool {
	return s.event == "message_start" || s.event == "message_delta"
}

func (s *sseUsage) wanted() bool {
	return bytes.HasPrefix(s.line, []byte("event:")) || (bytes.HasPrefix(s.line, []byte("data:")) && s.interesting())
}

func (s *sseUsage) handle(line []byte) {
	switch {
	case len(line) == 0:
		s.event = ""
	case bytes.HasPrefix(line, []byte("event:")):
		s.event = strings.TrimSpace(string(line[len("event:"):]))
		if s.event == "error" {
			s.u.errored = true
		}
	case bytes.HasPrefix(line, []byte("data:")) && s.interesting():
		var ev struct {
			Message struct {
				Model string     `json:"model"`
				Usage *wireUsage `json:"usage"`
			} `json:"message"`
			Usage *wireUsage `json:"usage"`
		}
		if json.Unmarshal(line[len("data:"):], &ev) != nil {
			return
		}
		if s.event == "message_start" {
			s.u.merge(ev.Message.Model, ev.Message.Usage)
		} else {
			s.u.merge("", ev.Usage)
		}
	}
}

func (s *sseUsage) result() usage { return s.u }

// jsonUsage keeps a copy of a JSON response, up to maxJSONUsage, and reads
// its usage at the end.
type jsonUsage struct {
	buf  []byte
	over bool
}

func (j *jsonUsage) write(p []byte) {
	if j.over {
		return
	}
	if len(j.buf)+len(p) > maxJSONUsage {
		j.over, j.buf = true, nil
		return
	}
	j.buf = append(j.buf, p...)
}

func (j *jsonUsage) result() usage {
	var u usage
	if j.over {
		return u
	}
	var body struct {
		Model string     `json:"model"`
		Usage *wireUsage `json:"usage"`
	}
	if json.Unmarshal(j.buf, &body) == nil {
		u.merge(body.Model, body.Usage)
	}
	return u
}

// meteredPath is the inbound path whose responses carry usage.
const meteredPath = "/v1/messages"

// meter passes a response body through unchanged, feeding each chunk to sink
// as it is read, and notes whether the body was read to its end or the first
// error reading it.
type meter struct {
	io.ReadCloser
	sink usageSink
	sse  bool
	eof  bool
	err  error
}

func (m *meter) Read(p []byte) (int, error) {
	n, err := m.ReadCloser.Read(p)
	if n > 0 {
		m.sink.write(p[:n])
	}
	switch {
	case err == io.EOF:
		m.eof = true
	case err != nil && m.err == nil:
		m.err = err
	}
	return n, err
}

// newMeter wraps resp's body when it is a successful, uncompressed response
// to a metered request whose usage can be read; otherwise it returns nil.
func newMeter(resp *http.Response, metered bool) *meter {
	if !metered || resp.StatusCode != http.StatusOK || resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return nil
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	m := &meter{ReadCloser: resp.Body}
	switch {
	case strings.HasPrefix(ct, "text/event-stream"):
		m.sink, m.sse = &sseUsage{}, true
	case strings.HasPrefix(ct, "application/json"):
		m.sink = &jsonUsage{}
	default:
		return nil
	}
	resp.Body = m
	return m
}

// prefixCapture passes a request body through, keeping its first modelPrefix
// bytes. The transport may read the body on another goroutine.
type prefixCapture struct {
	io.ReadCloser
	mu  sync.Mutex
	buf []byte
}

func (c *prefixCapture) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.mu.Lock()
		if k := min(n, modelPrefix-len(c.buf)); k > 0 {
			c.buf = append(c.buf, p[:k]...)
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *prefixCapture) prefix() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf
}

// requestModel returns the top-level "model" of a JSON object from a prefix
// of it, or "" when the prefix ends first.
func requestModel(b []byte) string {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return ""
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return ""
		}
		if k, _ := t.(string); k == "model" {
			t, _ = dec.Token()
			s, _ := t.(string)
			return s
		}
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return ""
		}
	}
	return ""
}
