package service

import (
	"context"
	"sync"
)

const authQuotaRefreshParallel = 4

// Share the refresh gate across reloads that reuse the same store. A slow
// credential holds one slot while its snapshot and history are being updated.
type authQuotaRefreshGate struct {
	mu     sync.Mutex
	active map[string]chan struct{}
	slots  chan struct{}
}

func newAuthQuotaRefreshGate() *authQuotaRefreshGate {
	return &authQuotaRefreshGate{
		active: make(map[string]chan struct{}),
		slots:  make(chan struct{}, authQuotaRefreshParallel),
	}
}

func (g *authQuotaRefreshGate) claim(ctx context.Context, key string) (func(), error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		g.mu.Lock()
		pending := g.active[key]
		if pending == nil {
			g.active[key] = make(chan struct{})
			g.mu.Unlock()
			break
		}
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-pending:
		}
	}
	releaseKey := func() {
		g.mu.Lock()
		close(g.active[key])
		delete(g.active, key)
		g.mu.Unlock()
	}
	select {
	case g.slots <- struct{}{}:
		return func() {
			<-g.slots
			releaseKey()
		}, nil
	case <-ctx.Done():
		releaseKey()
		return nil, ctx.Err()
	}
}

func (s *Service) refreshAuthQuotaFile(ctx context.Context, source AuthQuotaSource, callback string, file AuthQuotaFile, mode authQuotaLoadMode) (AuthQuotaOverviewItem, error) {
	release, err := s.authQuotaRefresher.claim(ctx, authQuotaFileKey(file))
	if err != nil {
		return AuthQuotaOverviewItem{}, err
	}
	defer release()
	if err := ctx.Err(); err != nil {
		return AuthQuotaOverviewItem{}, err
	}
	item, ok := s.loadAuthQuotaItem(ctx, source, callback, file, mode)
	if !ok {
		return AuthQuotaOverviewItem{}, errAuthQuotaNotFound
	}
	return s.attachAuthQuotaActions(ctx, s.withAuthConcurrency(ctx, item)), nil
}

func authQuotaFileKey(file AuthQuotaFile) string {
	return quotaProvider(file.Provider) + "\x00" + first(file.ID, file.Name, file.AuthIndex)
}
