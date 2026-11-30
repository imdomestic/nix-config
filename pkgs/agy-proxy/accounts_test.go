package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// fixedPool is a pool of accounts named as given, each a fixed credential
// whose token and project are its name.
func fixedPool(c *clock, names ...string) *pool {
	p := newPool()
	p.now = c.now
	p.logger.SetOutput(io.Discard)
	for _, name := range names {
		p.byName[name] = &account{name: name, source: fixedCredentials{credential{AccessToken: name, Project: name}}}
	}
	p.names = names
	return p
}

// sessionFor finds a session id starting with prefix whose hash lands on
// name among p's accounts.
func sessionFor(t *testing.T, p *pool, name, prefix string) string {
	t.Helper()
	for i := 0; i < 1000; i++ {
		session := prefix + strconv.Itoa(i)
		if a, _ := fixedPool(&clock{}, p.names...).pick(session, "", nil); a.name == name {
			return session
		}
	}
	t.Fatal("no session hashes to " + name)
	return ""
}

func limit(p *pool, a *account, model, retryAfter, body string) {
	resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}}
	if retryAfter != "" {
		resp.Header.Set("Retry-After", retryAfter)
	}
	p.observe(a, model, resp, []byte(body))
}

const m = "gemini-test"

func TestSessionsStickAndNewOnesSpillPastA429(t *testing.T) {
	c := &clock{time.Unix(1_000_000, 0)}
	p := fixedPool(c, "a", "b", "c")
	onA := sessionFor(t, p, "a", "first-")
	first, err := p.pick(onA, m, nil)
	if err != nil || first.name != "a" {
		t.Fatal("session didn't go to the account it hashes to")
	}
	limit(p, first, m, "60", "")
	if again, _ := p.pick(onA, m, nil); again != first {
		t.Fatal("an active session moved after a short 429")
	}
	if spilled, _ := p.pick(sessionFor(t, p, "a", "second-"), m, nil); spilled.name == "a" {
		t.Fatal("a new session went to an account cooling down")
	}
	if other, _ := p.pick(sessionFor(t, p, "a", "other-model-"), "gemini-other", nil); other.name != "a" {
		t.Fatal("a 429 for one model kept another model off the account")
	}
	c.t = c.t.Add(61 * time.Second)
	if back, _ := p.pick(sessionFor(t, p, "a", "third-"), m, nil); back.name != "a" {
		t.Fatal("an account stayed avoided after its cooldown")
	}
}

func TestSessionsLeaveAnAccountOutOfQuotaOrModel(t *testing.T) {
	c := &clock{time.Unix(1_000_000, 0)}
	p := fixedPool(c, "a", "b")
	onA := sessionFor(t, p, "a", "s-")
	first, _ := p.pick(onA, m, nil)
	limit(p, first, m, "", `{"error":{"code":429,"message":"Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 77h22m7s."}}`)
	moved, _ := p.pick(onA, m, nil)
	if moved.name != "b" {
		t.Fatal("a session stayed on an account out of quota for days")
	}
	if again, _ := p.pick(onA, m, nil); again != moved {
		t.Fatal("a moved session didn't stick to its new account")
	}
	if a, _ := p.pick(onA, m, map[string]bool{"b": true}); a.name != "a" {
		t.Fatal("a session stayed on an account that doesn't serve its model")
	}
	if a, _ := p.pick(sessionFor(t, p, "b", "n-"), m, map[string]bool{"b": true}); a.name != "a" {
		t.Fatal("a new session went to an account that doesn't serve its model")
	}
}

func TestSessionlessRequestsRotateAndAllLimitedStillAnswers(t *testing.T) {
	c := &clock{time.Unix(1_000_000, 0)}
	p := fixedPool(c, "a", "b", "c")
	var seen []string
	for i := 0; i < 6; i++ {
		a, _ := p.pick("", "", nil)
		seen = append(seen, a.name)
	}
	if strings.Join(seen, "") != "abcabc" {
		t.Fatalf("sessionless requests didn't rotate: %v", seen)
	}
	for _, name := range p.names {
		limit(p, p.byName[name], m, "30", "")
	}
	if a, err := p.pick("anything", m, nil); err != nil || a == nil {
		t.Fatal("all accounts limited left no account; the client should see upstream's 429")
	}
	if a, err := p.pick("anything-else", m, map[string]bool{"a": true, "b": true, "c": true}); err != nil || a == nil {
		t.Fatal("no account serving the model left no account; the client should see upstream's answer")
	}
}

func TestCooldownFromRetryAfterOrMessage(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	for _, tc := range []struct {
		retryAfter, body string
		want             time.Duration
	}{
		{"", "", defaultCooldown},
		{"120", "", 2 * time.Minute},
		{"0", "", time.Second},
		{"999999999", "", maxCooldown},
		{"soon", "", defaultCooldown},
		{now.Add(10 * time.Minute).UTC().Format(http.TimeFormat), "", 10 * time.Minute},
		{"", "Individual quota reached. Resets in 77h22m7s.", 77*time.Hour + 22*time.Minute + 7*time.Second},
		{"", "resets in 45s", 45 * time.Second},
		{"30", "Resets in 2h", 30 * time.Second},
		{"", "Resets in soon", defaultCooldown},
	} {
		if got := cooldown(tc.retryAfter, []byte(tc.body), now); got != tc.want {
			t.Errorf("Retry-After %q, body %q: %s, want %s", tc.retryAfter, tc.body, got, tc.want)
		}
	}
}

func TestDirPoolTakesOnlyPrivateAccountFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "accounts")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"main.json", "work.json", "main.json.lock", ".agy-oauth-tmp", "Bad.json", "notes.txt", "x..json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "sub.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "main.json"), filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	p := dirPool(dir, true, nil)
	if _, err := p.pick("", "", nil); err != nil || strings.Join(p.names, ",") != "main,work" {
		t.Fatalf("accounts %v", p.names)
	}
	work := p.byName["work"]
	if err := os.Remove(filepath.Join(dir, "main.json")); err != nil {
		t.Fatal(err)
	}
	if a, _ := p.pick("", "", nil); a != work || strings.Join(p.names, ",") != "work" {
		t.Fatal("a removed account file stayed an account")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := p.pick("", "", nil); err == nil {
		t.Fatal("a directory others can read still gave accounts")
	}
}

func TestSessionsSpreadOverAccounts(t *testing.T) {
	for _, names := range [][]string{{"a", "b"}, {"a", "b", "c"}} {
		p := fixedPool(&clock{}, names...)
		counts := map[string]int{}
		for i := 0; i < 300; i++ {
			a, _ := p.pick("max-"+strconv.Itoa(i), "", nil)
			counts[a.name]++
		}
		for _, name := range names {
			if counts[name] < 300/len(names)/2 {
				t.Fatalf("sessions spread unevenly over %v: %v", names, counts)
			}
		}
	}
}

// Upstream: account "a" serves gemini-test and gemini-a-only, "b" only
// gemini-test; a token in limited answers 429 with Google's quota message.
func TestGenerationRoutesByModelAndAvoidsAccountOutOfQuota(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	limited := map[string]bool{}
	catalogs := map[string]string{"a": `{"models":{"gemini-test":{},"gemini-a-only":{}}}`, "b": `{"models":{"gemini-test":{}}}`}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, ":fetchAvailableModels") {
			_, _ = io.WriteString(w, catalogs[token])
			return
		}
		mu.Lock()
		calls = append(calls, token)
		over := limited[token]
		mu.Unlock()
		if over {
			w.WriteHeader(429)
			_, _ = io.WriteString(w, `{"error":{"code":429,"message":"Individual quota reached. Resets in 77h22m7s.","status":"RESOURCE_EXHAUSTED"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"response":{"candidates":[{"content":{"parts":[{"text":"OK"}]}}]}}`)
	}))
	t.Cleanup(upstream.Close)
	origin, _ := url.Parse(upstream.URL)
	accounts := fixedPool(&clock{}, "a", "b")
	accounts.now = time.Now
	p := newProxy(origin, upstream.Client().Transport, accounts, testKey, defaultUserAgent, 1<<20)
	send := func(model, session string) (int, string) {
		r := httptest.NewRequest("POST", "/v1beta/models/"+model+":generateContent", strings.NewReader(`{"contents":[]}`))
		r.Header.Set("Authorization", "Bearer "+testKey)
		r.Header.Set("X-Agy-Session-Id", session)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if code, _ := send("gemini-a-only", sessionFor(t, accounts, "b", "only-")); code != 200 {
		t.Fatal("a model only one account serves wasn't sent to it")
	}
	onA := sessionFor(t, accounts, "a", "conversation-")
	send("gemini-test", onA)
	mu.Lock()
	limited["a"] = true
	mu.Unlock()
	if code, body := send("gemini-test", onA); code != 429 || !strings.Contains(body, "Resets in") {
		t.Fatalf("a 429 wasn't passed on whole to the client: %d %s", code, body)
	}
	if code, _ := send("gemini-test", onA); code != 200 {
		t.Fatal("a session stayed on an account out of quota")
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(calls, ",") != "a,a,a,b" {
		t.Fatalf("upstream saw generation from %v", calls)
	}
}
