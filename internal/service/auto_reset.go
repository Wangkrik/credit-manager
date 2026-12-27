package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/yuluo688/credit-manager/internal/store"
)

const resetTolerance = 8 * time.Minute

type ResetOffer struct {
	ExpiresAt time.Time  `json:"expires_at"`
	TargetAt  *time.Time `json:"target_at,omitempty"`
	Attempted bool       `json:"attempted,omitempty"`
}

type ResetPreference struct {
	Enabled bool                    `json:"enabled"`
	Latest  *store.AutoResetOutcome `json:"latest,omitempty"`
}

// Read fields only from the credit itself, never from unrelated nested IDs.
func resetField(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := m[key].(string); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func availableResetCredits(credits []codexResetCredit, now time.Time) []codexResetCredit {
	var out []codexResetCredit
	seen := make(map[string]bool)
	for _, c := range credits {
		if c.ID == "" || seen[c.ID] || c.ResetType != "codex_rate_limits" || c.Status != "available" || c.ExpiresAt == nil || !c.ExpiresAt.After(now) {
			continue
		}
		seen[c.ID] = true
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ExpiresAt.Before(*out[j].ExpiresAt) })
	return out
}

// Use a persisted random seed so restarts, polling and page reloads never
// reroll an existing ticket. Late opt-ins use the remaining target interval.
func resetTarget(setting store.AutoResetSetting, c codexResetCredit) time.Time {
	start, end := c.ExpiresAt.Add(-2*time.Hour), c.ExpiresAt.Add(-30*time.Minute)
	if enabled := time.UnixMilli(setting.EnabledAtMS).UTC(); enabled.After(start) {
		start = enabled
	}
	if !start.Before(end) {
		return end
	}
	h := sha256.Sum256([]byte(setting.Seed + "\x00" + c.ID))
	offset := binary.BigEndian.Uint64(h[:8]) % uint64(end.Sub(start)+1)
	return start.Add(time.Duration(offset))
}

func (s *Service) attachResetOffers(ctx context.Context, item *AuthQuotaOverviewItem, snap quotaSnapshot) {
	item.ResetCredits = snap.ResetCredits
	now := time.Now().UTC()
	if item.Provider == "claude" {
		for _, expiry := range snap.ClaudeResetExpiries {
			if expiry.After(now) {
				item.ResetOffers = append(item.ResetOffers, ResetOffer{ExpiresAt: expiry})
			}
		}
		if item.ResetCredits == nil && len(item.ResetOffers) > 0 {
			n := float64(len(item.ResetOffers))
			item.ResetCredits = &n
		}
		return
	}
	if item.Provider != "codex" {
		return
	}
	setting, err := s.store.AutoResetSetting(ctx, item.AuthID, item.AuthIndex)
	if err == nil {
		item.AutoReset = &ResetPreference{Enabled: setting.Seed != ""}
		if item.AutoReset.Enabled {
			item.AutoReset.Latest, _ = s.store.LatestAutoReset(ctx, setting.AccountKey)
		}
	}
	if item.ResetCredits != nil && *item.ResetCredits == 0 {
		return
	}
	credits := availableResetCredits(snap.ResetCreditList, now)
	// Discount expired entries only when the list accounts for the entire count.
	if item.ResetCredits != nil && *item.ResetCredits > float64(len(credits)) &&
		*item.ResetCredits == float64(len(availableResetCredits(snap.ResetCreditList, time.Time{}))) {
		n := float64(len(credits))
		item.ResetCredits = &n
	}
	for _, c := range credits {
		offer := ResetOffer{ExpiresAt: *c.ExpiresAt}
		if setting.Seed != "" {
			target := resetTarget(setting, c)
			offer.TargetAt = &target
			offer.Attempted, _ = s.store.AutoResetAttempted(ctx, c.ID)
		}
		item.ResetOffers = append(item.ResetOffers, offer)
	}
}

func resetIdentity(ctx context.Context, source AuthQuotaSource, f AuthQuotaFile) (quotaCredentials, string, error) {
	raw, err := source.GetAuthQuotaJSON(ctx, f.AuthIndex)
	if err != nil {
		return quotaCredentials{}, "", err
	}
	c, oauth, err := readCredentials(raw)
	account := first(c.accountID, f.Email, f.Account)
	if err != nil || !oauth || account == "" {
		return quotaCredentials{}, "", errors.New("cannot identify Codex account")
	}
	return c, fmt.Sprintf("%x", sha256.Sum256([]byte(account))), nil
}

func (s *Service) SetCodexAutoReset(ctx context.Context, id, index string, enabled bool) error {
	if id == "" || index == "" {
		return store.ErrInvalidArgument
	}
	if !enabled {
		return s.store.DisableAutoReset(ctx, id, index)
	}
	source, files, err := s.authQuotaFiles(ctx)
	if err != nil {
		return err
	}
	for _, file := range files {
		if file.Disabled || file.AuthIndex != index || first(file.ID, file.Name, file.AuthIndex) != id || quotaProvider(file.Provider) != "codex" {
			continue
		}
		_, key, err := resetIdentity(ctx, source, file)
		if err != nil {
			return err
		}
		return s.store.EnableAutoReset(ctx, store.AutoResetSetting{AuthID: id, AuthIndex: index, AccountKey: key})
	}
	return errAuthQuotaNotFound
}

func (s *Service) StartAutoReset() {
	ctx, cancel := context.WithCancel(context.Background())
	s.warmupMu.Lock()
	old := s.autoResetCancel
	s.autoResetCancel = cancel
	s.warmupMu.Unlock()
	if old != nil {
		old()
	}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		next := make(map[string]time.Time)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.checkAutoResets(ctx, next, time.Now)
			}
		}
	}()
}

func (s *Service) StopAutoReset() {
	s.warmupMu.Lock()
	cancel := s.autoResetCancel
	s.autoResetCancel = nil
	s.warmupMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Keep discovery independent of the optional background quota sync. With no
// enabled credentials, even the host auth list is never queried by this loop.
func (s *Service) checkAutoResets(ctx context.Context, next map[string]time.Time, clock func() time.Time) {
	settings, err := s.store.AutoResetSettings(ctx)
	if err != nil || len(settings) == 0 {
		return
	}
	source, files, err := s.authQuotaFiles(ctx)
	if err != nil {
		return
	}
	for _, v := range settings {
		for _, f := range files {
			if f.Disabled || f.AuthIndex != v.AuthIndex || first(f.ID, f.Name, f.AuthIndex) != v.AuthID || quotaProvider(f.Provider) != "codex" {
				continue
			}
			release, err := s.authQuotaRefresher.claim(ctx, authQuotaFileKey(f))
			if err != nil {
				return
			}
			s.checkResetAccount(ctx, source, f, v, next, clock)
			release()
			break
		}
	}
}

func (s *Service) checkResetAccount(ctx context.Context, source AuthQuotaSource, f AuthQuotaFile, v store.AutoResetSetting, next map[string]time.Time, clock func() time.Time) {
	now := clock().UTC()
	saved, _ := s.store.GetAuthQuotaSnapshot(ctx, "codex", v.AuthID)
	snap, _ := decodeQuotaSnapshot(saved.SnapshotJSON)
	const discoveryInterval = 15 * time.Minute
	if !now.Before(next[v.Seed]) && (snap.ResetCheckedAt == nil || now.Sub(*snap.ResetCheckedAt) >= discoveryInterval) {
		next[v.Seed] = now.Add(discoveryInterval)
		s.loadAuthQuotaItem(ctx, source, "", f, quotaFull)
		saved, _ = s.store.GetAuthQuotaSnapshot(ctx, "codex", v.AuthID)
		snap, _ = decodeQuotaSnapshot(saved.SnapshotJSON)
	}
	for _, c := range availableResetCredits(snap.ResetCreditList, now) {
		target := resetTarget(v, c)
		if !inResetWindow(now, target) {
			continue
		}
		if attempted, err := s.store.AutoResetAttempted(ctx, c.ID); err != nil || attempted {
			continue
		}
		s.redeemResetCredit(ctx, source, f, v, c, target, clock)
		return
	}
}

func inResetWindow(now, target time.Time) bool {
	return !now.Before(target.Add(-resetTolerance)) && !now.After(target.Add(resetTolerance))
}

func resetApplicable(payload map[string]any) bool {
	for _, keys := range [][]string{{"available_count", "availableCount"}, {"applicable_available_count", "applicableAvailableCount"}} {
		for _, key := range keys {
			if _, ok := payload[key]; ok {
				if count := number(payload, key); count == nil || *count < 1 {
					return false
				}
			}
		}
	}
	return true
}

// Only account-wide usage qualifies. Ignore model and code-review pools,
// forecasts, and cached quota data when deciding whether to spend a credit.
func resetNeeded(usage map[string]any) bool {
	data := codexPayload(usage)
	if limits, ok := objectAny(data, "rate_limit_reset_credits", "rateLimitResetCredits"); ok && !resetApplicable(limits) {
		return false
	}
	for _, window := range codexWindows(data) {
		if window.Scope == "account" && window.Used != nil && *window.Used > 0 {
			return true
		}
	}
	return false
}

type cooldownResetter interface {
	ResetQuotaCooldown(context.Context, string) error
}

func (s *Service) redeemResetCredit(ctx context.Context, source AuthQuotaSource, f AuthQuotaFile, v store.AutoResetSetting, credit codexResetCredit, target time.Time, clock func() time.Time) {
	creds, key, err := resetIdentity(ctx, source, f)
	if err != nil || key != v.AccountKey {
		return
	}
	headersForCredit := creditHeaders(creds)
	list, err := request(ctx, source, "", http.MethodGet, codexCreditsURL, headersForCredit, nil)
	if err != nil || !resetApplicable(list) {
		return
	}
	match := false
	for _, fresh := range availableResetCredits(parseCodexResetCredits(list), clock()) {
		if fresh.ID == credit.ID && fresh.ExpiresAt.Equal(*credit.ExpiresAt) {
			match = true
			break
		}
	}
	if !match {
		return
	}
	usage, err := request(ctx, source, "", http.MethodGet, codexUsageURL, codexHeaders(creds), nil)
	if err != nil || !resetNeeded(usage) {
		return
	}
	requestID, err := uuid.NewRandom()
	if err != nil {
		return
	}
	body, err := json.Marshal(map[string]string{"credit_id": credit.ID, "redeem_request_id": requestID.String()})
	if err != nil {
		return
	}
	now := clock().UTC()
	if !inResetWindow(now, target) || !credit.ExpiresAt.After(now) || ctx.Err() != nil {
		return
	}
	claimed, err := s.store.ClaimAutoReset(ctx, v, credit.ID, requestID.String(), now)
	if err != nil || !claimed {
		return
	}
	// Never retry an ambiguous POST or use another ticket to recover from it.
	reply, err := request(ctx, source, "", http.MethodPost, CodexConsumeURL, headersForCredit, body)
	status := "unconfirmed"
	if code, _ := reply["code"].(string); err == nil && (code == "reset" || code == "already_redeemed") {
		status = code
		if host, ok := source.(cooldownResetter); !ok || host.ResetQuotaCooldown(ctx, f.AuthIndex) != nil {
			status = "cooldown_failed"
		}
	} else if e, ok := err.(*quotaHTTPStatusError); ok && e.status >= 400 && e.status < 500 {
		status = fmt.Sprintf("http_%d", e.status)
	}
	_ = s.store.FinishAutoReset(context.WithoutCancel(ctx), requestID.String(), status)
	s.loadAuthQuotaItem(ctx, source, "", f, quotaFull)
}
