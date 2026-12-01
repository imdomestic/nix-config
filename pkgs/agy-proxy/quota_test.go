package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestQuotaAnswersEachAccountsSummary(t *testing.T) {
	summary := `{"groups":[{"displayName":"Gemini Models","buckets":[{"bucketId":"gemini-weekly","window":"weekly","remainingFraction":0.75}]}]}`
	p := testProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1internal:loadCodeAssist":
			_, _ = io.WriteString(w, `{"cloudaicompanionProject":"private-project"}`)
		case "/v1internal:retrieveUserQuotaSummary":
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), "private-project") || r.Header.Get("Authorization") != "Bearer google-token" {
				t.Error("quota asked without the account's project and token")
			}
			_, _ = io.WriteString(w, summary)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}, fixedCredentials{credential{AccessToken: "google-token"}})

	w := request(p, "GET", "/quota", "")
	var got struct {
		Accounts []accountQuota `json:"accounts"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Accounts) != 1 {
		t.Fatalf("bad quota answer: %d %s", w.Code, w.Body.String())
	}
	if got.Accounts[0].Account != "test" || string(got.Accounts[0].Summary) != summary || got.Accounts[0].Error != "" {
		t.Fatalf("summary not passed on: %+v", got.Accounts[0])
	}
	if strings.Contains(w.Body.String(), "google-token") {
		t.Fatal("the account's token leaked")
	}

	r := request(p, "POST", "/quota", "")
	if r.Code != 404 {
		t.Fatalf("POST /quota answered %d", r.Code)
	}
	anonymous := httptest.NewRecorder()
	p.ServeHTTP(anonymous, httptest.NewRequest("GET", "/quota", nil))
	if anonymous.Code != 401 {
		t.Fatalf("GET /quota without the key answered %d", anonymous.Code)
	}
}
