package plugin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/yuluo688/credit-manager/internal/money"
	"github.com/yuluo688/credit-manager/internal/service"
	"github.com/yuluo688/credit-manager/internal/store"
	"github.com/yuluo688/credit-manager/internal/usageparse"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const authWarmupHeader = "X-Credit-Manager-Warmup"

type warmupLease struct {
	RunID       string
	Nonce       string
	Auth        store.AuthIdentity
	Model       string
	StartedAt   time.Time
	CompletedAt time.Time
	ExpiresAt   time.Time
	Usage       money.TokenUsage
}

var activeWarmups = struct {
	sync.Mutex
	byNonce map[string]*warmupLease
}{byNonce: make(map[string]*warmupLease)}

type hostAuthWarmupExecutor struct{}

func (hostAuthWarmupExecutor) ExecuteAuthWarmup(ctx context.Context, request service.AuthWarmupRequest) (service.AuthWarmupResult, error) {
	if request.Auth.Empty() || len(request.Models) == 0 {
		return service.AuthWarmupResult{}, errors.New("warmup target unavailable")
	}
	startedAt := request.RequestedAt
	if startedAt.IsZero() {
		startedAt = time.Now().UTC()
	}
	body, err := json.Marshal(map[string]any{
		"messages":   []map[string]string{{"role": "user", "content": "."}},
		"max_tokens": 1,
		"stream":     false,
	})
	if err != nil {
		return service.AuthWarmupResult{}, err
	}
	// The manual picker can supply a large catalog. Bound billable attempts
	// and keep every fallback on the same credential and warmup run.
	const maxAttempts = 3
	var result service.AuthWarmupResult
	var lastErr error
	for _, model := range request.Models {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if len(result.Attempts) >= maxAttempts {
			break
		}
		model = strings.TrimSpace(model)
		if model == "" {
			continue
		}
		nonce, err := newWarmupNonce()
		if err != nil {
			return result, err
		}
		lease := &warmupLease{RunID: request.RunID, Nonce: nonce, Auth: request.Auth, Model: model, StartedAt: startedAt, ExpiresAt: startedAt.Add(2 * time.Minute)}
		registerWarmupLease(lease)
		headers := make(http.Header)
		headers.Set(authWarmupHeader, nonce)
		response, responseHeaders, status, err := hostModelExecute("", pluginapi.ExecutorRequest{
			SourceFormat: firstNonEmpty(request.EntryProtocol, "openai"),
			Format:       firstNonEmpty(request.EntryProtocol, "openai"),
			Model:        model,
			Headers:      headers,
		}, body, false, hostExecOptions{PinAuthID: request.Auth.AuthID, RawHeaders: true})
		result.Model = model
		if err == nil && (status < http.StatusOK || status >= http.StatusMultipleChoices) {
			err = warmupResponseError(status, response)
		}
		if err == nil {
			result.Usage = usageparse.FromResponseBody(response, request.EntryProtocol).Usage
			finishWarmupLease(nonce, time.Now().UTC(), result.Usage)
			result.Attempts = append(result.Attempts, store.AuthWarmupAttempt{Model: model})
			return result, nil
		}
		finishWarmupLease(nonce, time.Now().UTC(), money.TokenUsage{})
		attempt := service.WarmupFailure(request.Auth.Provider, model, err)
		result.Attempts = append(result.Attempts, attempt)
		lastErr = err
		// A different model cannot fix invalid credentials or a canceled operation.
		var detail *pluginabi.Error
		if attempt.HTTPStatus == http.StatusUnauthorized || attempt.ErrorCode == "missing_api_key" || attempt.ErrorCode == "unauthorized" ||
			attempt.ErrorCode == "canceled" || responseHeaders.Get("Retry-After") != "" ||
			(errors.As(err, &detail) && detail.RetryAfterSeconds > 0) {
			break
		}
	}
	for _, attempt := range result.Attempts {
		if attempt.ErrorCode != "target_unavailable" {
			return result, lastErr
		}
	}
	return result, service.ErrAuthWarmupModelUnavailable
}

// warmupResponseError retains only safe, actionable upstream classifications.
// Never persist opaque provider bodies because they can contain request context.
func warmupResponseError(status int, body []byte) error {
	message := strings.ToLower(string(body))
	reason := fmt.Sprintf("warmup request returned status %d", status)
	switch {
	case strings.Contains(message, "missing api key"):
		reason = "warmup request missing API key"
	case strings.Contains(message, "unauthorized"), status == http.StatusUnauthorized:
		reason = "warmup request unauthorized"
	case strings.Contains(message, "rate limit"), status == http.StatusTooManyRequests:
		reason = "warmup request rate limited"
	case strings.Contains(message, "model_not_found"), strings.Contains(message, "unsupported model"), strings.Contains(message, "model not found"):
		reason = "warmup target unavailable"
	}
	return pluginabi.NewError("warmup_failed", reason, status)
}

func newWarmupNonce() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate warmup nonce: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func registerWarmupLease(lease *warmupLease) {
	if lease == nil || strings.TrimSpace(lease.Nonce) == "" {
		return
	}
	activeWarmups.Lock()
	defer activeWarmups.Unlock()
	pruneWarmupLeasesLocked(time.Now())
	activeWarmups.byNonce[lease.Nonce] = lease
}

func finishWarmupLease(nonce string, completedAt time.Time, usage money.TokenUsage) {
	activeWarmups.Lock()
	defer activeWarmups.Unlock()
	if lease := activeWarmups.byNonce[strings.TrimSpace(nonce)]; lease != nil {
		lease.CompletedAt = completedAt.UTC()
		lease.ExpiresAt = completedAt.Add(2 * time.Minute)
		lease.Usage = usage
	}
}

func warmupTarget(headers http.Header, candidates []service.AuthPickCandidate) (string, bool, error) {
	nonce := strings.TrimSpace(headers.Get(authWarmupHeader))
	if nonce == "" {
		return "", false, nil
	}
	activeWarmups.Lock()
	defer activeWarmups.Unlock()
	pruneWarmupLeasesLocked(time.Now())
	lease := activeWarmups.byNonce[nonce]
	if lease == nil {
		// Unknown headers must never influence normal client scheduling.
		return "", false, nil
	}
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate.ID) == strings.TrimSpace(lease.Auth.AuthID) && warmupProvidersMatch(candidate.Provider, lease.Auth.Provider) {
			return candidate.ID, true, nil
		}
	}
	return "", true, errors.New("warmup target unavailable")
}

func isWarmupUsage(record pluginapi.UsageRecord) bool {
	activeWarmups.Lock()
	defer activeWarmups.Unlock()
	pruneWarmupLeasesLocked(time.Now())
	for _, lease := range activeWarmups.byNonce {
		matchesAuth := lease != nil && (strings.TrimSpace(record.AuthID) == strings.TrimSpace(lease.Auth.AuthID) ||
			(strings.TrimSpace(lease.Auth.AuthIndex) != "" && strings.TrimSpace(record.AuthIndex) == strings.TrimSpace(lease.Auth.AuthIndex)))
		matchesModel := lease != nil && (strings.TrimSpace(record.Model) == strings.TrimSpace(lease.Model) || strings.TrimSpace(record.Alias) == strings.TrimSpace(lease.Model))
		if !matchesAuth || !warmupProvidersMatch(record.Provider, lease.Auth.Provider) || !matchesModel {
			continue
		}
		if !lease.Usage.HasTokens() || record.Detail.InputTokens != lease.Usage.Input || record.Detail.OutputTokens != lease.Usage.Output {
			continue
		}
		requestedAt := record.RequestedAt
		if requestedAt.IsZero() {
			continue
		}
		end := lease.CompletedAt
		if end.IsZero() {
			end = time.Now()
		}
		if !requestedAt.Before(lease.StartedAt.Add(-time.Second)) && !requestedAt.After(end.Add(time.Second)) {
			return true
		}
	}
	return false
}

func pruneWarmupLeasesLocked(now time.Time) {
	for nonce, lease := range activeWarmups.byNonce {
		if lease == nil || !lease.ExpiresAt.After(now) {
			delete(activeWarmups.byNonce, nonce)
		}
	}
}

func warmupProvidersMatch(left, right string) bool {
	normalize := func(value string) string {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "openai", "chatgpt", "codex":
			return "codex"
		case "anthropic", "claude":
			return "claude"
		case "google", "gemini", "antigravity":
			return "antigravity"
		case "moonshot", "kimi":
			return "kimi"
		case "grok", "xai":
			return "xai"
		default:
			return strings.ToLower(strings.TrimSpace(value))
		}
	}
	return normalize(left) != "" && normalize(left) == normalize(right)
}
