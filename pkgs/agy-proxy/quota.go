package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// GET /quota answers each account's quota as Google gives it to the
// Antigravity client's usage panel (retrieveUserQuotaSummary): per model group,
// the fraction of its weekly and five-hour limits that remains. Only the host
// reaches it; nginx forwards nothing outside /v1 and /v1beta. See
// docs/agy-proxy.md#quota.

type accountQuota struct {
	Account string          `json:"account"`
	Summary json.RawMessage `json:"summary,omitempty"`
	Error   string          `json:"error,omitempty"`
}

func (p *proxy) quota(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	answers := []accountQuota{}
	for _, a := range p.accounts.list() {
		answer := accountQuota{Account: a.name}
		if summary, err := p.quotaOf(ctx, a); err != nil {
			answer.Error = err.Error()
		} else {
			answer.Summary = summary
		}
		answers = append(answers, answer)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"accounts": answers})
}

func (p *proxy) quotaOf(ctx context.Context, a *account) (json.RawMessage, error) {
	c, err := a.source.Load(ctx)
	if err != nil {
		return nil, errCredentials
	}
	project, err := p.projectFor(ctx, a, c)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]string{"project": project})
	resp, err := p.call(ctx, a, "retrieveUserQuotaSummary", body, c.AccessToken)
	if err != nil {
		return nil, errors.New("quota transport failed")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, errors.New("quota read failed")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("quota upstream status %d", resp.StatusCode)
	}
	if !json.Valid(data) {
		return nil, errors.New("invalid upstream quota")
	}
	return data, nil
}
