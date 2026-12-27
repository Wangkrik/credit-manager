package management

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/yuluo688/credit-manager/internal/config"
	"github.com/yuluo688/credit-manager/internal/service"
	"github.com/yuluo688/credit-manager/internal/store"
	"github.com/yuluo688/credit-manager/internal/usageparse"
)

func TestOverviewWithoutRecentKeepsAllAggregates(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	svc, err := service.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	key, _, err := svc.MintKey(ctx, service.BootstrapCallerID, "test", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := svc.BuildReservePlan(ctx, "test-model", []byte(`{"model":"test-model","max_tokens":100}`))
	if err != nil {
		t.Fatal(err)
	}
	usage := usageparse.FromResponseBody([]byte(`{"usage":{"prompt_tokens":10,"completion_tokens":20}}`), "openai")
	for _, id := range []string{"first", "second"} {
		res, err := svc.Reserve(ctx, key, plan, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.SettleFromUsage(ctx, res, plan, usage, "openai", store.UsageMetrics{}); err != nil {
			t.Fatal(err)
		}
	}

	for _, mode := range []string{"default", "compact", "charts"} {
		query := map[string][]string{"limit": {"1"}}
		wantRows := 1
		if mode == "compact" {
			query["include_recent"] = []string{"0"}
			wantRows = 0
		}
		if mode == "charts" {
			query["view"] = []string{"charts"}
			wantRows = 0
		}
		resp, err := getOverview(ctx, svc, query)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("overview: status=%d err=%v", resp.StatusCode, err)
		}
		var got struct {
			Recent  []json.RawMessage          `json:"recent_usage"`
			Summary store.UsageFilteredSummary `json:"usage_summary"`
			Models  []store.UsageModelSummary  `json:"usage_by_model"`
			Trend   []store.UsageTrendBucket   `json:"usage_trend"`
		}
		if err := json.Unmarshal(resp.Body, &got); err != nil {
			t.Fatal(err)
		}
		if mode == "charts" {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(resp.Body, &fields); err != nil {
				t.Fatal(err)
			}
			if len(fields) != 4 || fields["filters"] == nil || resp.Headers.Get("Cache-Control") != "no-store" {
				t.Fatal("chart view must return only the range aggregates and filters without HTTP caching")
			}
		}
		var trendCount int64
		for _, bucket := range got.Trend {
			trendCount += bucket.RequestCount
		}
		if (mode != "charts" && got.Recent == nil) || len(got.Recent) != wantRows || got.Summary.RequestCount != 2 || got.Summary.TotalTokens != 60 ||
			len(got.Models) != 1 || got.Models[0].RequestCount != 2 || trendCount != 2 {
			t.Fatalf("mode=%s rows=%d summary=%+v models=%+v trend count=%d", mode, len(got.Recent), got.Summary, got.Models, trendCount)
		}
	}
}
