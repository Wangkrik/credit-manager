package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/yuluo688/credit-manager/internal/store"
)

type resetFixture struct {
	*fakeQuotaSource
	list, usage, response string
	posts                 []AuthQuotaHTTPRequest
	cooldowns             []string
}

func (f *resetFixture) DoAuthQuotaHTTP(_ context.Context, _ string, r AuthQuotaHTTPRequest) (AuthQuotaHTTPResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r)
	var body string
	switch {
	case r.Method == http.MethodPost && r.URL == CodexConsumeURL:
		f.posts = append(f.posts, r)
		body = f.response
	case r.Method == http.MethodGet && r.URL == codexUsageURL:
		body = f.usage
	case r.Method == http.MethodGet && r.URL == codexCreditsURL:
		body = f.list
	case r.Method == http.MethodGet && strings.Contains(r.URL, "/plan_limit_history"):
		body = `{"periods":[]}`
	}
	if body == "" {
		return AuthQuotaHTTPResponse{}, errors.New("connection interrupted")
	}
	return AuthQuotaHTTPResponse{StatusCode: http.StatusOK, Body: []byte(body)}, nil
}

func (f *resetFixture) ResetQuotaCooldown(_ context.Context, index string) error {
	f.cooldowns = append(f.cooldowns, index)
	return nil
}

func resetUsage(primary, secondary float64) string {
	return fmt.Sprintf(`{"rate_limit":{"primary_window":{"used_percent":%g},"secondary_window":{"used_percent":%g}},"code_review_rate_limit":{"primary_window":{"used_percent":80}}}`, primary, secondary)
}

func resetOverview(t *testing.T, s *Service) AuthQuotaOverviewItem {
	t.Helper()
	got, err := s.AuthQuotaOverview(t.Context(), "", AuthQuotaFilter{})
	if err != nil || len(got.Items) != 1 || got.Items[0].AutoReset == nil {
		t.Fatalf("expected one account with settings, got %+v, %v", got, err)
	}
	return got.Items[0]
}

func resetAccount(t *testing.T) (*Service, *resetFixture, store.AutoResetSetting, time.Time) {
	t.Helper()
	ctx := t.Context()
	s := quotaService(t)
	expiry := time.Now().UTC().Add(4 * time.Hour).Truncate(time.Second)
	f := &resetFixture{
		fakeQuotaSource: &fakeQuotaSource{files: []AuthQuotaFile{{ID: "auth", AuthIndex: "idx", Provider: "codex"}}, auth: quotaJSON("codex")},
		usage:           resetUsage(33, 17),
		list:            fmt.Sprintf(`{"available_count":1,"applicable_available_count":1,"credits":[{"id":"example-credit","status":"available","reset_type":"codex_rate_limits","expires_at":%q}]}`, expiry.Format(time.RFC3339)),
		response:        `{"code":"reset"}`,
	}
	s.SetAuthQuotaSource(f)
	if resetOverview(t, s).AutoReset.Enabled {
		t.Fatal("idle account opted in")
	}
	item, err := s.RefreshAuthQuota(ctx, "", "codex", "auth", "idx")
	if err != nil || item.ResetCredits == nil || *item.ResetCredits != 1 || len(item.ResetOffers) != 1 || !item.ResetOffers[0].ExpiresAt.Equal(expiry) || item.ResetOffers[0].TargetAt != nil || item.AutoReset.Enabled {
		t.Fatalf("read-only refresh: %+v, %v", item, err)
	}
	before := len(f.requests)
	s.checkAutoResets(ctx, map[string]time.Time{}, time.Now)
	if len(f.requests) != before || len(f.posts) != 0 {
		t.Fatal("disabled account contacted upstream")
	}
	if err := s.SetCodexAutoReset(ctx, "auth", "idx", true); err != nil {
		t.Fatal(err)
	}
	v, err := s.store.AutoResetSetting(ctx, "auth", "idx")
	if err != nil || v.Seed == "" {
		t.Fatalf("missing saved setting: %v", err)
	}
	got := resetOverview(t, s)
	if !got.AutoReset.Enabled || len(got.ResetOffers) != 1 || got.ResetOffers[0].TargetAt == nil {
		t.Fatalf("missing plan: %+v", got)
	}
	if b, _ := json.Marshal(got); strings.Contains(string(b), "example-credit") || strings.Contains(string(b), v.Seed) {
		t.Fatal("internal credit details in console")
	}
	target := *got.ResetOffers[0].TargetAt
	if target.Before(expiry.Add(-2*time.Hour)) || target.After(expiry.Add(-30*time.Minute)) {
		t.Fatalf("bad target: %s for %s", target, expiry)
	}
	if err := s.SetCodexAutoReset(ctx, "auth", "idx", true); err != nil {
		t.Fatal(err)
	}
	if !resetOverview(t, s).ResetOffers[0].TargetAt.Equal(target) {
		t.Fatal("plan moved after reload")
	}
	return s, f, v, target
}

func TestAutoResetFreshUsageAndClaim(t *testing.T) {
	for _, test := range []struct {
		name, usage, reply, status string
	}{
		{"weekly used", resetUsage(0, 24), `{"code":"reset"}`, "reset"},
		{"five hour used", resetUsage(0.1, 0), `{"code":"reset"}`, "reset"},
		{"response lost", resetUsage(10, 20), "", "unconfirmed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, f, v, target := resetAccount(t)
			ctx := t.Context()
			next := map[string]time.Time{v.Seed: target.Add(time.Hour)}
			tick := func(at time.Time) { s.checkAutoResets(ctx, next, func() time.Time { return at }) }
			tick(target.Add(-resetTolerance - time.Nanosecond))
			tick(target.Add(resetTolerance + time.Nanosecond))
			f.usage = resetUsage(0, 0)
			tick(target.Add(-resetTolerance))
			if len(f.posts) != 0 {
				t.Fatal("used a credit outside the window or with both quotas full")
			}
			f.usage, f.response = test.usage, test.reply
			tick(target)
			tick(target.Add(resetTolerance))
			s.checkAutoResets(ctx, map[string]time.Time{}, func() time.Time { return target.Add(resetTolerance) })
			if len(f.posts) != 1 {
				t.Fatalf("got %d submissions", len(f.posts))
			}
			var post map[string]string
			if json.Unmarshal(f.posts[0].Body, &post) != nil || post["credit_id"] != "example-credit" || uuid.Validate(post["redeem_request_id"]) != nil || f.posts[0].Header.Get("Chatgpt-Account-Id") != "account-1" {
				t.Fatal("invalid request")
			}
			if test.status == "reset" && (len(f.cooldowns) != 1 || f.cooldowns[0] != "idx") || test.status != "reset" && len(f.cooldowns) != 0 {
				t.Fatalf("wrong cooldowns %v", f.cooldowns)
			}
			got := resetOverview(t, s)
			if got.AutoReset.Latest == nil || got.AutoReset.Latest.Status != test.status || !got.ResetOffers[0].Attempted {
				t.Fatalf("wrong outcome: %+v", got.AutoReset)
			}
		})
	}
}

func TestAutoResetRechecksBeforeSpending(t *testing.T) {
	s, f, v, target := resetAccount(t)
	ctx := t.Context()
	check := func() {
		t.Helper()
		s.checkAutoResets(ctx, map[string]time.Time{v.Seed: target.Add(time.Hour)}, func() time.Time { return target })
		if len(f.posts) != 0 {
			t.Fatal("spent despite failed check")
		}
	}
	list := f.list
	for _, bad := range []string{"", `{"credits":[]}`, strings.Replace(list, `"applicable_available_count":1`, `"applicable_available_count":0`, 1), strings.Replace(list, `"available"`, `"consumed"`, 1), strings.Replace(list, "example-credit", "another", 1), strings.Replace(list, "codex_rate_limits", "other", 1)} {
		f.list = bad
		check()
	}
	f.list = list
	for _, bad := range []string{"", `{}`, `{"rate_limit":{"primary_window":{}}}`, `{"rate_limit_reset_credits":{"applicable_available_count":0},"rate_limit":{"primary_window":{"used_percent":50}}}`} {
		f.usage = bad
		check()
	}
	f.usage = resetUsage(50, 0)
	f.auth = strings.Replace(f.auth, "account-1", "account-2", 1)
	check()
	f.auth = quotaJSON("codex")
	f.files[0].Disabled = true
	check()
	f.files[0].Disabled = false
	if err := s.SetCodexAutoReset(ctx, "auth", "idx", false); err != nil {
		t.Fatal(err)
	}
	check()
	if resetOverview(t, s).AutoReset.Enabled {
		t.Fatal("setting still enabled")
	}
	if err := s.SetCodexAutoReset(ctx, "auth", "idx", true); err != nil {
		t.Fatal(err)
	}
	if claimed, err := s.store.ClaimAutoReset(ctx, v, "example-credit", "old-request", target); err != nil || claimed {
		t.Fatalf("stale opt-in accepted: %t %v", claimed, err)
	}
}

func TestClaudeResetCreditsRequireExplicitOffers(t *testing.T) {
	for _, offers := range []bool{false, true} {
		body := `{"five_hour":{"utilization":0,"resets_at":"2030-01-01T00:00:00Z"}}`
		if offers {
			body = body[:len(body)-1] + `,"limit_resets":{"available_count":1,"credits":[{"status":"available","expires_at":"2099-01-01T00:00:00Z"}]}}`
		}
		snap, err := claude(t.Context(), &fakeQuotaSource{responses: map[string]string{"oauth/usage": body}}, "", quotaCredentials{token: "fixture"}, true)
		if err != nil || (snap.ResetCredits != nil) != offers || (len(snap.ClaudeResetExpiries) == 1) != offers {
			t.Fatalf("offers=%t: %+v %v", offers, snap, err)
		}
	}
}
