package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// One line per upstream call made on an account's behalf: who asked (client
// address, User-Agent, a hash of the session), which account and model served
// it, what came back (status, Google's error reason) and the tokens it used.
// No prompt, output, key or token is written. See docs/agy-proxy.md#access-log.

type requestInfo struct {
	id      string
	route   string
	client  string
	agent   string
	mu      sync.Mutex
	session string
}

type requestInfoKey struct{}

var requestSequence atomic.Uint64

// withRequestInfo tags r with who sent it. Behind the host's nginx the peer is
// loopback and the client is in X-Real-IP; a peer that is not loopback is the
// client itself.
func withRequestInfo(r *http.Request) *http.Request {
	client := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		client = host
	}
	if ip := net.ParseIP(client); ip != nil && ip.IsLoopback() {
		if real := strings.TrimSpace(r.Header.Get("X-Real-IP")); net.ParseIP(real) != nil {
			client = real
		}
	}
	info := &requestInfo{
		id:     fmt.Sprintf("r-%x-%x", time.Now().UnixNano(), requestSequence.Add(1)),
		route:  r.URL.Path,
		client: client,
		agent:  logValue(r.Header.Get("User-Agent"), 120),
	}
	return r.WithContext(context.WithValue(r.Context(), requestInfoKey{}, info))
}

func requestInfoFrom(ctx context.Context) *requestInfo {
	info, _ := ctx.Value(requestInfoKey{}).(*requestInfo)
	return info
}

// noteSession records the session a request is routed by, as a short hash.
func noteSession(ctx context.Context, session string) {
	info := requestInfoFrom(ctx)
	if info == nil || session == "" {
		return
	}
	sum := sha256.Sum256([]byte(session))
	info.mu.Lock()
	info.session = hex.EncodeToString(sum[:4])
	info.mu.Unlock()
}

// logValue makes a header value safe for one key=value field.
func logValue(value string, limit int) string {
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' {
			return '_'
		}
		return r
	}, value)
	if len(value) > limit {
		value = value[:limit]
	}
	return value
}

type callUsage struct {
	Prompt   int64 `json:"promptTokenCount"`
	Cached   int64 `json:"cachedContentTokenCount"`
	Output   int64 `json:"candidatesTokenCount"`
	Thoughts int64 `json:"thoughtsTokenCount"`
}

var reasonPattern = regexp.MustCompile(`"reason"\s*:\s*"([A-Z0-9_]{1,64})"`)
var statusPattern = regexp.MustCompile(`"status"\s*:\s*"([A-Z0-9_]{1,64})"`)

// usageIn reads the last usageMetadata in the tail of an upstream body: a
// stream's final event or a JSON response's end both carry it.
func usageIn(tail []byte) (callUsage, bool) {
	var usage callUsage
	at := bytes.LastIndex(tail, []byte(`"usageMetadata"`))
	if at < 0 {
		return usage, false
	}
	open := bytes.IndexByte(tail[at:], '{')
	if open < 0 {
		return usage, false
	}
	if json.NewDecoder(bytes.NewReader(tail[at+open:])).Decode(&usage) != nil {
		return usage, false
	}
	return usage, true
}

const callTailBytes = 32 << 10

// callTap passes an upstream body through, keeping its last bytes so that the
// call can be logged with its usage or error reason once the handler closes it.
type callTap struct {
	body  io.ReadCloser
	tail  []byte
	bytes int64
	once  sync.Once
	done  func(tail []byte, bytes int64)
}

func (t *callTap) Read(p []byte) (int, error) {
	n, err := t.body.Read(p)
	if n > 0 {
		t.bytes += int64(n)
		t.tail = append(t.tail, p[:n]...)
		if len(t.tail) > callTailBytes {
			t.tail = append(t.tail[:0], t.tail[len(t.tail)-callTailBytes:]...)
		}
	}
	return n, err
}

func (t *callTap) Close() error {
	t.once.Do(func() { t.done(t.tail, t.bytes) })
	return t.body.Close()
}

// logCall writes the call's line. err is a transport failure, when there was
// no response.
func (p *proxy) logCall(ctx context.Context, a *account, action, model string, requestBytes int, status int, tail []byte, responseBytes int64, started time.Time, err error) {
	if p.accessLog == nil {
		return
	}
	info := requestInfoFrom(ctx)
	if info == nil {
		info = &requestInfo{id: "-", route: "-", client: "-"}
	}
	info.mu.Lock()
	session := info.session
	info.mu.Unlock()
	if session == "" {
		session = "-"
	}
	name := "-"
	if a != nil {
		name = a.name
	}
	if model == "" {
		model = "-"
	}
	var line strings.Builder
	fmt.Fprintf(&line, "agy-proxy upstream_call id=%s route=%s client=%s session=%s account=%s action=%s model=%s", info.id, info.route, info.client, session, name, action, model)
	if err != nil {
		fmt.Fprintf(&line, " status=transport_error")
	} else {
		fmt.Fprintf(&line, " status=%d", status)
		if status != http.StatusOK {
			if m := reasonPattern.FindSubmatch(tail); m != nil {
				fmt.Fprintf(&line, " reason=%s", m[1])
			} else if m := statusPattern.FindSubmatch(tail); m != nil {
				fmt.Fprintf(&line, " reason=%s", m[1])
			}
		}
		if usage, ok := usageIn(tail); ok {
			fmt.Fprintf(&line, " prompt=%d cached=%d output=%d thoughts=%d", usage.Prompt, usage.Cached, usage.Output, usage.Thoughts)
		}
	}
	fmt.Fprintf(&line, " request_bytes=%d response_bytes=%d ms=%d ua=%s", requestBytes, responseBytes, time.Since(started).Milliseconds(), strconv.Quote(info.agent))
	// Notice, not info: gizmo's journal stores only notice and above.
	priority := 5
	if err != nil || status != http.StatusOK {
		priority = 4
	}
	p.accessLog.Printf("<%d>%s", priority, line.String())
}
