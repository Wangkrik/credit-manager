package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yuluo688/credit-manager/internal/money"
	"github.com/yuluo688/credit-manager/internal/service"
	"github.com/yuluo688/credit-manager/internal/store"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestWarmupTargetPinsOnlyRegisteredNonce(t *testing.T) {
	activeWarmups.Lock()
	activeWarmups.byNonce = map[string]*warmupLease{}
	activeWarmups.Unlock()
	lease := &warmupLease{
		Nonce: "nonce", Auth: store.AuthIdentity{AuthID: "auth-1", Provider: "claude"}, Model: "claude-haiku",
		StartedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Minute),
	}
	registerWarmupLease(lease)
	headers := make(http.Header)
	headers.Set(authWarmupHeader, "nonce")
	id, handled, err := warmupTarget(headers, []service.AuthPickCandidate{{ID: "other", Provider: "claude"}, {ID: "auth-1", Provider: "anthropic"}})
	if err != nil || !handled || id != "auth-1" {
		t.Fatalf("target = (%q, %t, %v)", id, handled, err)
	}
	headers.Set(authWarmupHeader, "unknown")
	if _, handled, err := warmupTarget(headers, []service.AuthPickCandidate{{ID: "other", Provider: "claude"}}); err != nil || handled {
		t.Fatalf("unknown nonce = handled:%t err:%v", handled, err)
	}
}

func TestWarmupExecutorTriesAnotherSelectedModelForSameAuth(t *testing.T) {
	oldHost := HostCall
	defer func() { HostCall = oldHost }()
	attempts := 0
	HostCall = func(method string, raw []byte) ([]byte, int, error) {
		if method != pluginabi.MethodHostModelExecute {
			return nil, 0, errors.New("unexpected host call")
		}
		attempts++
		if attempts == 1 {
			return nil, 0, errors.New("warmup target unavailable")
		}
		encoded, err := okEnvelope(pluginapi.HostModelExecutionResponse{StatusCode: http.StatusOK, Body: []byte(`{"usage":{"prompt_tokens":2,"completion_tokens":1}}`)})
		return encoded, 0, err
	}
	result, err := (hostAuthWarmupExecutor{}).ExecuteAuthWarmup(context.Background(), service.AuthWarmupRequest{
		RunID: "run", Auth: store.AuthIdentity{AuthID: "auth-1", Provider: "codex"}, Models: []string{"not-supported", "gpt-5.6-luna"}, EntryProtocol: "openai", RequestedAt: time.Now(),
	})
	if err != nil || attempts != 2 || result.Model != "gpt-5.6-luna" || result.Usage.Input != 2 || result.Usage.Output != 1 {
		t.Fatalf("result=%#v attempts=%d err=%v", result, attempts, err)
	}
}

func TestWarmupUsageIsNotEligibleForCustomerFallback(t *testing.T) {
	now := time.Now().UTC()
	activeWarmups.Lock()
	activeWarmups.byNonce = map[string]*warmupLease{
		"nonce": {Nonce: "nonce", Auth: store.AuthIdentity{AuthID: "auth-1", Provider: "claude"}, Model: "claude-haiku", StartedAt: now.Add(-time.Second), CompletedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Minute), Usage: money.TokenUsage{Input: 2, Output: 1}},
	}
	activeWarmups.Unlock()
	record := pluginapi.UsageRecord{AuthID: "auth-1", Provider: "anthropic", Model: "claude-haiku", RequestedAt: now, Detail: pluginapi.UsageDetail{InputTokens: 2, OutputTokens: 1}}
	if !isWarmupUsage(record) {
		t.Fatal("warmup usage must be ignored by customer attribution")
	}
	record.Detail.OutputTokens = 2
	if isWarmupUsage(record) {
		t.Fatal("nearby customer usage with different tokens must not be ignored")
	}
}

func TestWarmupResponseErrorClassifiesMissingAPIKey(t *testing.T) {
	err := warmupResponseError(http.StatusUnauthorized, []byte(`{"error":"Missing API key"}`))
	if err == nil || err.Error() != "warmup request missing API key" {
		t.Fatalf("warmup response error = %v", err)
	}
}

type warmupQuotaFixture struct{}

func (warmupQuotaFixture) ListAuthQuotaFiles(context.Context) ([]service.AuthQuotaFile, error) {
	return []service.AuthQuotaFile{{ID: "only", AuthIndex: "idx", Provider: "claude"}}, nil
}
func (warmupQuotaFixture) GetAuthQuotaJSON(context.Context, string) ([]byte, error) {
	return []byte(`{"tokens":{"access_token":"fixture"}}`), nil
}
func (warmupQuotaFixture) DoAuthQuotaHTTP(context.Context, string, service.AuthQuotaHTTPRequest) (service.AuthQuotaHTTPResponse, error) {
	return service.AuthQuotaHTTPResponse{StatusCode: 200, Body: []byte(`{"five_hour":{"utilization":0.1,"resets_at":"2030-01-01T00:00:00Z"}}`)}, nil
}

func TestClaudeWarmupFallbackHistory(t *testing.T) {
	for _, test := range []struct {
		name                 string
		firstCode            int
		secondCode           int
		wantStatus, wantCode string
		wantCalls            int
	}{
		{"opaque callback failure", 0, 200, "succeeded", "execution_failed", 2},
		{"model rejected", 403, 200, "succeeded", "forbidden", 2},
		{"both failed", 503, 429, "failed", "server_error", 2},
		{"auth expired", 401, 0, "failed", "unauthorized", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			svc := newLifecycleTestService(t)
			svc.SetAuthQuotaSource(warmupQuotaFixture{})
			svc.SetAuthWarmupExecutor(hostAuthWarmupExecutor{})
			old := HostCall
			defer func() { HostCall = old }()
			calls := 0
			const haiku, sonnet = "claude-haiku-5-5", "claude-sonnet-5-5"
			HostCall = func(method string, raw []byte) ([]byte, int, error) {
				var req hostModelExecutionRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					t.Fatal(err)
				}
				if method != pluginabi.MethodHostModelExecute || req.AuthID != "only" || calls >= test.wantCalls || req.Model != []string{haiku, sonnet}[calls] {
					t.Fatalf("unexpected attempt %d: %s, model %s", calls, method, req.Model)
				}
				calls++
				if calls == 1 {
					return executorFailureFixture(test.firstCode)
				}
				encoded, err := okEnvelope(pluginapi.HostModelExecutionResponse{StatusCode: test.secondCode, Body: []byte(`{"usage":{"prompt_tokens":2,"completion_tokens":1},"debug":"do-not-store"}`)})
				return encoded, 0, err
			}
			ctx := context.Background()
			item, err := svc.WarmupAuthQuota(ctx, "claude", "only", "idx", []string{sonnet, " " + haiku, haiku, sonnet})
			if err != nil {
				t.Fatal(err)
			}
			run := item.Warmup
			if calls != test.wantCalls || run == nil || run.Status != test.wantStatus || len(run.Attempts) != test.wantCalls || run.Attempts[0].ErrorCode != test.wantCode || run.Attempts[0].HTTPStatus != test.firstCode || run.Model != run.Attempts[calls-1].Model {
				t.Fatalf("calls=%d run=%+v", calls, run)
			}
			if test.secondCode == 429 && (run.ErrorCode != "rate_limited" || run.Attempts[1].HTTPStatus != 429) {
				t.Fatalf("wrong terminal failure: %+v", run)
			}
			if run.Status == "succeeded" && (run.ErrorCode != "" || run.InputTokens != 2 || run.OutputTokens != 1) {
				t.Fatalf("wrong final usage: %+v", run)
			}
			runs, err := svc.Store().ListAuthWarmupRuns(ctx, "claude", "only", 10)
			if err != nil || len(runs) != 1 || len(runs[0].Attempts) != calls {
				t.Fatalf("history=%+v err=%v", runs, err)
			}
			raw, err := json.Marshal(runs)
			if err != nil || strings.Contains(string(raw), "do-not-store") {
				t.Fatal("unsafe warmup history")
			}
		})
	}
}

func executorFailureFixture(status int) ([]byte, int, error) {
	raw, err := executorErrorEnvelope(pluginabi.NewError("host_call_failed", "model execution failed do-not-store", status))
	return raw, 1, err
}

func TestWarmupRetryBoundAndCancellation(t *testing.T) {
	old := HostCall
	defer func() { HostCall = old }()
	req := service.AuthWarmupRequest{Auth: store.AuthIdentity{AuthID: "only", Provider: "claude"}, Models: []string{"a", "b", "c", "d"}}
	HostCall = func(string, []byte) ([]byte, int, error) { return executorFailureFixture(502) }
	exec := hostAuthWarmupExecutor{}
	if result, err := exec.ExecuteAuthWarmup(context.Background(), req); err == nil || len(result.Attempts) != 3 {
		t.Fatalf("bound: %+v %v", result, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if result, err := exec.ExecuteAuthWarmup(ctx, req); !errors.Is(err, context.Canceled) || len(result.Attempts) != 0 {
		t.Fatalf("canceled: %+v %v", result, err)
	}
	HostCall = func(string, []byte) ([]byte, int, error) {
		raw, err := okEnvelope(pluginapi.HostModelExecutionResponse{StatusCode: 429, Headers: http.Header{"Retry-After": {"60"}}})
		return raw, 0, err
	}
	if result, err := exec.ExecuteAuthWarmup(context.Background(), req); err == nil || len(result.Attempts) != 1 {
		t.Fatalf("retry-after: %+v %v", result, err)
	}
}
