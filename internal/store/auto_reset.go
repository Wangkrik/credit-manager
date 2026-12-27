package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// A setting exists only for an opted-in credential. AccountKey is a digest,
// never the OAuth token. The seed keeps per-credit schedules stable on restart.
type AutoResetSetting struct {
	AuthID, AuthIndex, AccountKey, Seed string
	EnabledAtMS                         int64
}

func (s *Store) EnableAutoReset(ctx context.Context, setting AutoResetSetting) error {
	if setting.AuthID == "" || setting.AuthIndex == "" || setting.AccountKey == "" {
		return ErrInvalidArgument
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO codex_auto_reset(auth_id,auth_index,account_key,seed,enabled_at_ms)
		VALUES(?,?,?,hex(randomblob(16)),?)
		ON CONFLICT(auth_id) DO UPDATE SET auth_index=excluded.auth_index,account_key=excluded.account_key,
			seed=excluded.seed,enabled_at_ms=excluded.enabled_at_ms
		WHERE auth_index!=excluded.auth_index OR account_key!=excluded.account_key`, setting.AuthID, setting.AuthIndex, setting.AccountKey, nowUnixMilli())
	return err
}

func (s *Store) DisableAutoReset(ctx context.Context, id, index string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM codex_auto_reset WHERE auth_id=? AND auth_index=?`, id, index)
	return err
}

func (s *Store) AutoResetSetting(ctx context.Context, id, index string) (AutoResetSetting, error) {
	v := AutoResetSetting{AuthID: id, AuthIndex: index}
	err := s.db.QueryRowContext(ctx, `SELECT account_key,seed,enabled_at_ms FROM codex_auto_reset
		WHERE auth_id=? AND auth_index=?`, id, index).Scan(&v.AccountKey, &v.Seed, &v.EnabledAtMS)
	if errors.Is(err, sql.ErrNoRows) {
		return AutoResetSetting{}, nil
	}
	return v, err
}

func (s *Store) AutoResetSettings(ctx context.Context) ([]AutoResetSetting, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT auth_id,auth_index,account_key,seed,enabled_at_ms FROM codex_auto_reset`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var settings []AutoResetSetting
	for rows.Next() {
		var v AutoResetSetting
		if err := rows.Scan(&v.AuthID, &v.AuthIndex, &v.AccountKey, &v.Seed, &v.EnabledAtMS); err != nil {
			return nil, err
		}
		settings = append(settings, v)
	}
	return settings, rows.Err()
}

type AutoResetOutcome struct {
	Status string    `json:"status"`
	At     time.Time `json:"at"`
}

func (s *Store) LatestAutoReset(ctx context.Context, accountKey string) (*AutoResetOutcome, error) {
	var result AutoResetOutcome
	var ms int64
	err := s.db.QueryRowContext(ctx, `SELECT status,started_at_ms FROM codex_reset_attempts
		WHERE account_key=? ORDER BY started_at_ms DESC LIMIT 1`, accountKey).Scan(&result.Status, &ms)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	result.At = time.UnixMilli(ms).UTC()
	return &result, nil
}

// Claim and recheck the opt-in in a single write. Even after a process crash
// or lost response a credit cannot be sent twice, including via another auth.
func (s *Store) ClaimAutoReset(ctx context.Context, v AutoResetSetting, creditID, requestID string, now time.Time) (bool, error) {
	if creditID == "" || requestID == "" {
		return false, ErrInvalidArgument
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO codex_reset_attempts(credit_id,account_key,request_id,started_at_ms,status)
		SELECT ?,account_key,?,?,'unconfirmed' FROM codex_auto_reset WHERE auth_id=? AND auth_index=? AND account_key=? AND seed=?
		ON CONFLICT(credit_id) DO NOTHING`, creditID, requestID, now.UnixMilli(), v.AuthID, v.AuthIndex, v.AccountKey, v.Seed)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) FinishAutoReset(ctx context.Context, requestID, status string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE codex_reset_attempts SET status=? WHERE request_id=?`, status, requestID)
	return err
}

func (s *Store) AutoResetAttempted(ctx context.Context, creditID string) (bool, error) {
	var exists bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM codex_reset_attempts WHERE credit_id=?)`, creditID).Scan(&exists)
	return exists, err
}
