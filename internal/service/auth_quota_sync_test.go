package service

import (
	"context"
	"testing"
	"time"
)

type blockingQuotaSource struct {
	*fakeQuotaSource
	started chan string
	release chan struct{}
}

func (s *blockingQuotaSource) DoAuthQuotaHTTP(ctx context.Context, callback string, req AuthQuotaHTTPRequest) (AuthQuotaHTTPResponse, error) {
	s.started <- req.Header.Get("Authorization")
	select {
	case <-s.release:
		return s.fakeQuotaSource.DoAuthQuotaHTTP(ctx, callback, req)
	case <-ctx.Done():
		return AuthQuotaHTTPResponse{}, ctx.Err()
	}
}

func TestBackgroundQuotaSyncRefreshesDistinctCredentialsConcurrently(t *testing.T) {
	svc := quotaService(t)
	source := &blockingQuotaSource{
		fakeQuotaSource: &fakeQuotaSource{
			files: []AuthQuotaFile{
				{ID: "auth-a", AuthIndex: "a", Provider: "kimi"},
				{ID: "auth-b", AuthIndex: "b", Provider: "kimi"},
			},
			auths: map[string]string{
				"a": `{"tokens":{"access_token":"first-fixture"}}`,
				"b": `{"tokens":{"access_token":"second-fixture"}}`,
			},
			responses: map[string]string{"/coding/v1/usages": `{"usage":{"used":20,"limit":100,"remaining":80}}`},
		},
		started: make(chan string, 2),
		release: make(chan struct{}),
	}
	svc.SetAuthQuotaSource(source)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.syncAllAuthQuotas(ctx, time.Hour, time.Now())
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	seen := make(map[string]bool)
	for range 2 {
		select {
		case credential := <-source.started:
			seen[credential] = true
		case <-ctx.Done():
			t.Fatal("both upstream calls must start before either is released")
		}
	}
	if len(seen) != 2 {
		t.Fatal("expected requests for two distinct credentials")
	}
	close(source.release)
	<-done
	for _, id := range []string{"auth-a", "auth-b"} {
		if snapshot, err := svc.store.GetAuthQuotaSnapshot(ctx, "kimi", id); err != nil || snapshot.LastSuccessAt == nil {
			t.Fatalf("no successful snapshot for %s: %v", id, err)
		}
	}
}
