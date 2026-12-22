package service

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"xops-aegis-guard/logger"
)

const (
	blockedCursor = "blocked_event"
	// 首次上线只回看一小段时间，避免把历史拦截记录一次性刷进群。
	blockedInitialWindow = 10 * time.Minute
)

// collectBlockedEvents 只记录精准防御自动拦截的告警，不发送通知或入库。
func (s *Service) collectBlockedEvents(ctx context.Context) error {
	start, end, found, err := s.cursor.Window(blockedCursor, time.Now())
	if err != nil {
		return err
	}
	if !found {
		start = end - blockedInitialWindow.Milliseconds()
	}
	events, err := s.clients.PullBlockedEvents(ctx, alertPageSize, alertMaxPages, start, end)
	if err != nil {
		return err
	}
	for _, item := range events {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := json.Marshal(item)
		if err != nil {
			return fmt.Errorf("encode blocked alert: %w", err)
		}
		var fields map[string]any
		if err := json.Unmarshal(data, &fields); err != nil {
			return fmt.Errorf("decode blocked alert: %w", err)
		}
		data, err = json.Marshal(s.mask(fields))
		if err != nil {
			return fmt.Errorf("encode masked blocked alert: %w", err)
		}
		logger.Infof("aliyun blocked alert: %s", data)
	}
	logger.Infof("aliyun blocked alerts collected: count=%d", len(events))
	return s.commitCursor(ctx, blockedCursor, end, len(events))
}
