package main

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestEachUpstreamCallIsLoggedWithoutContent(t *testing.T) {
	banned := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, ":fetchAvailableModels") {
			_, _ = io.WriteString(w, `{"models":{"gemini-test":{}}}`)
			return
		}
		if banned {
			w.WriteHeader(403)
			_, _ = io.WriteString(w, `{"error":{"code":403,"message":"This service has been disabled in this account for violation of Terms of Service.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TOS_VIOLATION"}]}}`)
			return
		}
		_, _ = io.WriteString(w, `{"response":{"candidates":[{"content":{"parts":[{"text":"secret answer"}]}}],"usageMetadata":{"promptTokenCount":1200,"cachedContentTokenCount":1000,"candidatesTokenCount":34,"thoughtsTokenCount":56,"totalTokenCount":1290}}}`)
	}))
	t.Cleanup(upstream.Close)
	origin, _ := url.Parse(upstream.URL)
	accounts := fixedPool(&clock{}, "alt")
	accounts.now = time.Now
	p := newProxy(origin, upstream.Client().Transport, accounts, testKey, defaultUserAgent, 1<<20)
	var lines bytes.Buffer
	p.accessLog = log.New(&lines, "", 0)
	send := func() {
		r := httptest.NewRequest("POST", "/v1beta/models/gemini-test:generateContent", strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"secret prompt"}]}]}`))
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("X-Real-IP", "100.64.0.7")
		r.Header.Set("User-Agent", "pi/1.6 \"quoted\"")
		r.Header.Set("Authorization", "Bearer "+testKey)
		r.Header.Set("X-Agy-Session-Id", "session-1")
		p.ServeHTTP(httptest.NewRecorder(), r)
	}
	send()
	banned = true
	send()
	got := strings.Split(strings.TrimSpace(lines.String()), "\n")
	if len(got) != 2 {
		t.Fatalf("want a line per call, got %q", got)
	}
	for _, want := range []string{"<5>agy-proxy upstream_call ", "route=/v1beta/models/gemini-test:generateContent", "client=100.64.0.7", "account=alt", "action=generateContent", "model=gemini-test", "status=200", "prompt=1200 cached=1000 output=34 thoughts=56", `ua="pi/1.6 _quoted_"`} {
		if !strings.Contains(got[0], want) {
			t.Fatalf("missing %q in %s", want, got[0])
		}
	}
	for _, want := range []string{"<4>agy-proxy upstream_call ", "status=403 reason=TOS_VIOLATION"} {
		if !strings.Contains(got[1], want) {
			t.Fatalf("missing %q in %s", want, got[1])
		}
	}
	session := strings.Fields(got[0][strings.Index(got[0], "session="):])[0]
	if session == "session=-" || session == "session=session-1" || !strings.Contains(got[1], session) {
		t.Fatalf("the session must be the same short hash on both lines, never the ID itself: %s", session)
	}
	if strings.Contains(lines.String(), "secret") || strings.Contains(lines.String(), testKey) {
		t.Fatalf("content or key in the log: %s", lines.String())
	}
}

func TestUsageIsReadFromAStreamsLastEvent(t *testing.T) {
	stream := []byte("data: {\"response\":{\"usageMetadata\":{\"promptTokenCount\":5}}}\n\ndata: {\"response\":{\"candidates\":[],\"usageMetadata\":{\"promptTokenCount\":9,\"candidatesTokenCount\":3}}}\n\n")
	usage, ok := usageIn(stream)
	if !ok || usage.Prompt != 9 || usage.Output != 3 {
		t.Fatalf("usage = %+v, %v", usage, ok)
	}
	if _, ok := usageIn([]byte(`{"error":{}}`)); ok {
		t.Fatal("found usage where there is none")
	}
}

func TestClientAddressTrustsXRealIPOnlyFromLoopback(t *testing.T) {
	r := httptest.NewRequest("GET", "/v1/models", nil)
	r.RemoteAddr = "100.64.0.9:5000"
	r.Header.Set("X-Real-IP", "1.2.3.4")
	if got := requestInfoFrom(withRequestInfo(r).Context()).client; got != "100.64.0.9" {
		t.Fatalf("a direct peer's X-Real-IP was trusted: %s", got)
	}
}
