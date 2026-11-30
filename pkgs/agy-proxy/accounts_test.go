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
		if a, _ := fixedPool(&clock{}, p.names...).pick(session); a.name == name {
			return session
		}
	}
	t.Fatal("no session hashes to " + name)
	return ""
}

func limit(p *pool, a *account, retryAfter string) {
	resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}}
	if retryAfter != "" {
		resp.Header.Set("Retry-After", retryAfter)
	}
	p.observe(a, resp)
}

func TestSessionsStickAndNewOnesSpillPastA429(t *testing.T) {
	c := &clock{time.Unix(1_000_000, 0)}
	p := fixedPool(c, "a", "b", "c")
	onA := sessionFor(t, p, "a", "first-")
	first, err := p.pick(onA)
	if err != nil || first.name != "a" {
		t.Fatal("session didn't go to the account it hashes to")
	}
	limit(p, first, "60")
	if again, _ := p.pick(onA); again != first {
		t.Fatal("an active session moved after a 429")
	}
	other := sessionFor(t, p, "a", "second-")
	if spilled, _ := p.pick(other); spilled.name == "a" {
		t.Fatal("a new session went to an account cooling down")
	}
	c.t = c.t.Add(61 * time.Second)
	third := sessionFor(t, p, "a", "third-")
	if back, _ := p.pick(third); back.name != "a" {
		t.Fatal("an account stayed avoided after its cooldown")
	}
	// After the idle window a session is new again and may be re-placed.
	limit(p, first, "3600")
	c.t = c.t.Add(sessionIdle)
	if moved, _ := p.pick(onA); moved.name == "a" {
		t.Fatal("an idle session wasn't re-placed away from a cooling account")
	}
}

func TestSessionlessRequestsRotateAndAllLimitedStillAnswers(t *testing.T) {
	c := &clock{time.Unix(1_000_000, 0)}
	p := fixedPool(c, "a", "b", "c")
	var seen []string
	for i := 0; i < 6; i++ {
		a, _ := p.pick("")
		seen = append(seen, a.name)
	}
	if strings.Join(seen, "") != "abcabc" {
		t.Fatalf("sessionless requests didn't rotate: %v", seen)
	}
	for _, name := range p.names {
		limit(p, p.byName[name], "30")
	}
	if a, err := p.pick("anything"); err != nil || a == nil {
		t.Fatal("all accounts limited left no account; the client should see upstream's 429")
	}
}

func TestCooldownFromRetryAfter(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	for value, want := range map[string]time.Duration{
		"":       defaultCooldown,
		"120":    2 * time.Minute,
		"0":      time.Second,
		"999999": maxCooldown,
		"soon":   defaultCooldown,
		now.Add(10 * time.Minute).UTC().Format(http.TimeFormat): 10 * time.Minute,
	} {
		if got := cooldown(value, now); got != want {
			t.Errorf("Retry-After %q: %s, want %s", value, got, want)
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
	if _, err := p.pick(""); err != nil || strings.Join(p.names, ",") != "main,work" {
		t.Fatalf("accounts %v", p.names)
	}
	work := p.byName["work"]
	if err := os.Remove(filepath.Join(dir, "main.json")); err != nil {
		t.Fatal(err)
	}
	if a, _ := p.pick(""); a != work || strings.Join(p.names, ",") != "work" {
		t.Fatal("a removed account file stayed an account")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := p.pick(""); err == nil {
		t.Fatal("a directory others can read still gave accounts")
	}
}

func TestGenerationRoutesBySessionAndAvoidsLimitedAccount(t *testing.T) {
	var mu sync.Mutex
	var tokens []string
	limited := map[string]bool{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		tokens = append(tokens, token)
		over := limited[token]
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if over {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(429)
			_, _ = io.WriteString(w, `{"error":{"status":"RESOURCE_EXHAUSTED"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"response":{"candidates":[{"content":{"parts":[{"text":"OK"}]}}]}}`)
	}))
	t.Cleanup(upstream.Close)
	origin, _ := url.Parse(upstream.URL)
	accounts := fixedPool(&clock{time.Unix(1_000_000, 0)}, "a", "b")
	accounts.now = time.Now
	p := newProxy(origin, upstream.Client().Transport, accounts, testKey, defaultUserAgent, 1<<20)
	send := func(session string) int {
		r := httptest.NewRequest("POST", "/v1beta/models/gemini-test:generateContent", strings.NewReader(`{"contents":[]}`))
		r.Header.Set("Authorization", "Bearer "+testKey)
		r.Header.Set("X-Agy-Session-Id", session)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		return w.Code
	}
	onA := sessionFor(t, accounts, "a", "conversation-")
	send(onA)
	send(onA)
	mu.Lock()
	limited["a"] = true
	mu.Unlock()
	if send(onA) != 429 {
		t.Fatal("a 429 wasn't passed on to the client")
	}
	newOnA := sessionFor(t, accounts, "a", "another-")
	if send(newOnA) != 200 {
		t.Fatal("a new session wasn't sent to the other account")
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(tokens, ",") != "a,a,a,b" {
		t.Fatalf("upstream saw tokens %v", tokens)
	}
}

func TestSessionsSpreadOverAccounts(t *testing.T) {
	for _, names := range [][]string{{"a", "b"}, {"a", "b", "c"}} {
		p := fixedPool(&clock{}, names...)
		counts := map[string]int{}
		for i := 0; i < 300; i++ {
			a, _ := p.pick("max-" + strconv.Itoa(i))
			counts[a.name]++
		}
		for _, name := range names {
			if counts[name] < 300/len(names)/2 {
				t.Fatalf("sessions spread unevenly over %v: %v", names, counts)
			}
		}
	}
}
