package redisstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"xops-aegis-guard/pkg/cache"
)

const (
	keyPrefix     = "xops-aegis-guard:alert-cursor:"
	lockKey       = "xops-aegis-guard:alert-lock"
	overlap       = 2 * time.Minute
	initialWindow = 24 * time.Hour
)

var ErrUnavailable = errors.New("redis cursor store is unavailable")

type Cursor struct {
	CursorTime    int64     `json:"cursor_time"`
	LastSuccessAt time.Time `json:"last_success_at"`
	LastPullCount int       `json:"last_pull_count"`
}

type Store struct{}

func New() *Store { return &Store{} }

func (s *Store) Window(productType string, now time.Time) (start, end int64, found bool, err error) {
	if s == nil {
		return 0, 0, false, ErrUnavailable
	}
	end = now.UnixMilli()
	var cursor Cursor
	err = cache.Get(keyPrefix+productType, &cursor)
	if cache.IsMissing(err) {
		return now.Add(-initialWindow).UnixMilli(), end, false, nil
	}
	if err != nil {
		return 0, 0, false, fmt.Errorf("read alert cursor %s: %w", productType, err)
	}
	if cursor.CursorTime <= 0 {
		return now.Add(-initialWindow).UnixMilli(), end, false, nil
	}
	return cursor.CursorTime - overlap.Milliseconds(), end, true, nil
}

func (s *Store) Commit(productType string, end int64, count int) error {
	if s == nil {
		return ErrUnavailable
	}
	cursor := Cursor{CursorTime: end, LastSuccessAt: time.Now(), LastPullCount: count}
	return cache.Set(keyPrefix+productType, cursor, 0)
}

var ErrLockHeld = errors.New("previous round still running")

// WithRenewingLock cancels the work when the lease can no longer be renewed.
func (s *Store) WithRenewingLock(ctx context.Context, name string, ttl time.Duration, work func(context.Context) error) error {
	key, token, err := s.acquire(name, ttl)
	if err != nil {
		return err
	}
	defer cache.CompareAndDelete(key, token)

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				ok, err := cache.CompareAndExpire(key, token, ttl)
				if err != nil || !ok {
					cancel(fmt.Errorf("%s lease lost (renewed=%t): %v", name, ok, err))
					return
				}
			}
		}
	}()
	workErr := work(ctx)
	cause := context.Cause(ctx)
	cancel(nil)
	<-done
	return errors.Join(workErr, cause)
}

func (s *Store) AcquireNamedLock(name string, ttl time.Duration) (func(), error) {
	key, token, err := s.acquire(name, ttl)
	if err != nil {
		return nil, err
	}
	return func() { _, _ = cache.CompareAndDelete(key, token) }, nil
}

func (s *Store) acquire(name string, ttl time.Duration) (string, string, error) {
	if s == nil {
		return "", "", ErrUnavailable
	}
	tokenBytes := make([]byte, 16)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", "", fmt.Errorf("generate redis lock token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes)
	key := lockKey + ":" + name
	ok, err := cache.SetNX(key, token, ttl)
	if err != nil {
		return "", "", fmt.Errorf("acquire alert lock: %w", err)
	}
	if !ok {
		return "", "", ErrLockHeld
	}
	return key, token, nil
}

const tgRemindPrefix = "xops-aegis-guard:tg-remind:"

// TGRemindDue 返回该告警在 ttl 窗口内是否还没有向 TG 群提醒过。
func (s *Store) TGRemindDue(identity string) (bool, error) {
	if s == nil {
		return false, ErrUnavailable
	}
	var sentAt int64
	err := cache.Get(tgRemindPrefix+identity, &sentAt)
	if cache.IsMissing(err) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("read tg remind state: %w", err)
	}
	return false, nil
}

// MarkTGReminded 在提醒发送成功后记录，ttl 内不再重复提醒。
func (s *Store) MarkTGReminded(identity string, ttl time.Duration) error {
	if s == nil {
		return ErrUnavailable
	}
	return cache.Set(tgRemindPrefix+identity, time.Now().Unix(), ttl)
}
