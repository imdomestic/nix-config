package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A Google account the proxy may send generation to, with its own credentials
// and discovered project.
type account struct {
	name   string
	source credentialSource

	mu        sync.Mutex
	project   string
	identity  [32]byte
	projectAt time.Time
	catalog   map[string]bool // The models it serves; nil when not known.
	catalogAt time.Time       // When catalog was fetched, or last failed to be.

	limitedUntil map[string]time.Time // By model; guarded by pool.mu.
}

// Accounts are routed by session and model. A session stays on one account
// while it is active, because thought signatures and Responses replay blobs
// need not carry over to another account. A new session goes to the account its
// id hashes to, skipping accounts that don't serve the model and those that
// answered 429 for it recently. A session leaves its account only when that
// account no longer serves the model or is out of quota for it for longer than
// a session's idle window. Requests without a session rotate. Nothing is
// retried: a 429 still reaches the client, and only later requests avoid that
// account.
type pool struct {
	dir     string // Each <name>.json in it is an account; rescanned on every pick.
	refresh bool
	oauth   *oauthClient

	mu       sync.Mutex
	byName   map[string]*account
	names    []string // Sorted; the hash ring.
	sessions map[string]binding
	next     int
	now      func() time.Time
	logger   *log.Logger
}

type binding struct {
	name string
	last time.Time
}

const (
	sessionIdle     = 30 * time.Minute
	defaultCooldown = 5 * time.Minute
	maxCooldown     = 8 * 24 * time.Hour // Past a weekly quota's reset.
	maxSessions     = 4096
	catalogTTL      = time.Hour
	catalogRetry    = time.Minute
)

// Google's quota 429 says when it ends in its message rather than in
// Retry-After: "Individual quota reached. ... Resets in 77h22m7s."
var resetsIn = regexp.MustCompile(`(?i)resets in ((?:\d+h)?(?:\d+m)?(?:\d+(?:\.\d+)?s)?)`)

var accountName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

var errAccountName = errors.New("account name must be 1-32 characters of a-z, 0-9 and -, starting with a letter or digit")

func newPool() *pool {
	return &pool{byName: map[string]*account{}, sessions: map[string]binding{}, now: time.Now, logger: newUpstreamLogger()}
}

// dirPool reads accounts from dir, a private directory of <name>.json files.
func dirPool(dir string, refresh bool, oauth *oauthClient) *pool {
	p := newPool()
	p.dir, p.refresh, p.oauth = dir, refresh, oauth
	return p
}

// singleAccount is a pool of one fixed account, as with the macOS keychain;
// nil for no source.
func singleAccount(name string, source credentialSource) *pool {
	if source == nil {
		return nil
	}
	p := newPool()
	p.byName[name] = &account{name: name, source: source}
	p.names = []string{name}
	return p
}

// scan makes the accounts those in dir. Called with p.mu held. A directory
// that isn't private leaves no accounts, which answers 503.
func (p *pool) scan() {
	if p.dir == "" {
		return
	}
	var names []string
	info, err := os.Lstat(p.dir)
	if err == nil && info.IsDir() && privateOwned(info) {
		entries, _ := os.ReadDir(p.dir)
		for _, entry := range entries {
			name, ok := strings.CutSuffix(entry.Name(), ".json")
			if ok && entry.Type().IsRegular() && accountName.MatchString(name) {
				names = append(names, name)
			}
		}
	}
	sort.Strings(names)
	present := make(map[string]bool, len(names))
	for _, name := range names {
		present[name] = true
		if p.byName[name] == nil {
			file := filepath.Join(p.dir, name+".json")
			p.byName[name] = &account{name: name, source: &localCredentials{file: file, refreshFile: p.refresh, oauth: p.oauth}}
		}
	}
	for name := range p.byName {
		if !present[name] {
			delete(p.byName, name)
		}
	}
	p.names = names
}

// list is the current accounts.
func (p *pool) list() []*account {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.scan()
	accounts := make([]*account, len(p.names))
	for i, name := range p.names {
		accounts[i] = p.byName[name]
	}
	return accounts
}

// pick chooses the account for a request of session ("" for none) and model
// ("" for none); lacking names the accounts known not to serve model.
func (p *pool) pick(session, model string, lacking map[string]bool) (*account, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.scan()
	if len(p.names) == 0 {
		return nil, errCredentials
	}
	now := p.now()
	if session == "" {
		a := p.firstAvailable(p.next%len(p.names), now, model, lacking)
		p.next++
		return a, nil
	}
	if b, ok := p.sessions[session]; ok && now.Sub(b.last) < sessionIdle {
		if a := p.byName[b.name]; a != nil && !lacking[a.name] && a.limitedUntil[model].Sub(now) <= sessionIdle {
			p.sessions[session] = binding{b.name, now}
			return a, nil
		}
	}
	if len(p.sessions) >= maxSessions {
		for id, b := range p.sessions {
			if now.Sub(b.last) >= sessionIdle {
				delete(p.sessions, id)
			}
		}
	}
	sum := sha256.Sum256([]byte(session))
	a := p.firstAvailable(int(binary.BigEndian.Uint32(sum[:4])%uint32(len(p.names))), now, model, lacking)
	if len(p.sessions) < maxSessions {
		p.sessions[session] = binding{a.name, now}
	}
	return a, nil
}

// firstAvailable is the first account from start on the ring that serves
// model and isn't cooling down for it; failing that, the first that serves it;
// failing that, the one at start, whose answer the client then sees.
func (p *pool) firstAvailable(start int, now time.Time, model string, lacking map[string]bool) *account {
	var serving *account
	for i := range p.names {
		a := p.byName[p.names[(start+i)%len(p.names)]]
		if lacking[a.name] {
			continue
		}
		if !now.Before(a.limitedUntil[model]) {
			return a
		}
		if serving == nil {
			serving = a
		}
	}
	if serving != nil {
		return serving
	}
	return p.byName[p.names[start]]
}

// observe notes an upstream answer of a's for model, with the start of its
// body: after a 429, requests for model avoid a for as long as Retry-After or
// the message's "Resets in" says, or five minutes.
func (p *pool) observe(a *account, model string, resp *http.Response, body []byte) {
	if p == nil || a == nil || resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	wait := cooldown(resp.Header.Get("Retry-After"), body, now)
	if a.limitedUntil == nil {
		a.limitedUntil = map[string]time.Time{}
	}
	if until := now.Add(wait); until.After(a.limitedUntil[model]) {
		a.limitedUntil[model] = until
	}
	if len(p.names) > 1 {
		p.logger.Printf("<5>agy-proxy account_rate_limited account=%s model=%s cooldown=%s", a.name, model, wait.Round(time.Second))
	}
}

func cooldown(retryAfter string, body []byte, now time.Time) time.Duration {
	wait := defaultCooldown
	if seconds, err := strconv.ParseUint(retryAfter, 10, 31); err == nil {
		wait = time.Duration(seconds) * time.Second
	} else if at, err := http.ParseTime(retryAfter); err == nil {
		wait = at.Sub(now)
	} else if m := resetsIn.FindSubmatch(body); m != nil && len(m[1]) > 0 {
		if d, err := time.ParseDuration(string(m[1])); err == nil {
			wait = d
		}
	}
	return min(max(wait, time.Second), maxCooldown)
}
