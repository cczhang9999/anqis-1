package service

import (
	"context"
	"strings"
	"time"

	"xops-aegis-guard/logger"
	"xops-aegis-guard/pkg/aliyun"
	"xops-aegis-guard/pkg/redisstore"
)

const (
	blockedCursor = "blocked_event"
	// 首次上线只回看一小段时间，避免把过去 24 小时的拦截记录一次性刷进群。
	blockedInitialWindow = 10 * time.Minute
	// 同一事件同一发生时间在此期间内只转发一次。
	blockedClaimTTL = 24 * time.Hour
)

// collectBlockedEvents 把精准防御自动拦截的告警转发到安全组告警群。
// 这类告警无需研判确认，因此不入库，避免进入待确认列表和部门超时提醒。
// 同一主机的同名告警按 10 分钟窗口合并。
func (s *Service) collectBlockedEvents(ctx context.Context) error {
	if !s.notifier.Enabled() {
		return nil
	}
	robotID := s.notifier.SecurityRobotID()
	if robotID == 0 {
		return nil
	}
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
		payload := alertPayloadMap(s.mask(item.Payload))
		notice := redisstore.Notification{
			AlertType: blockedCursor,
			RobotID:   robotID,
			Title:     item.Title,
			Text:      s.maskMessage(buildBlockedAlertMessage(item, payload)),
		}
		eventID := firstNonEmptyMessage(item.ProviderID, item.UniqueInfo)
		claim := makeFingerprint(blockedCursor, item.AccountType, eventID, item.UUID, item.Title,
			firstNonEmptyMessage(item.LastTime, item.OccurrenceTime))
		group := makeFingerprint(blockedCursor, robotID, item.AccountType,
			firstNonEmptyMessage(item.UUID, item.InstanceID, item.InstanceName, eventID), item.Title)
		notice.ID = makeFingerprint(claim, time.Now().UnixNano())
		if err := s.cursor.QueueNotification(ctx, notice, claim, group, false, blockedClaimTTL, incidentNotificationWindow); err != nil {
			return err
		}
	}
	logger.Infof("aliyun blocked alerts collected: count=%d", len(events))
	return s.commitCursor(ctx, blockedCursor, end, len(events))
}

func buildBlockedAlertMessage(item aliyun.SuspEvent, payload map[string]any) string {
	var b strings.Builder
	writeMarkdownField(&b, "📑 告警名称", item.Title)
	writeMarkdownField(&b, "🆔 告警编号", firstNonEmptyMessage(item.ProviderID, item.UniqueInfo))
	writeMarkdownField(&b, "🚨 告警等级", coreSeverityText(normalizeSuspiciousSeverity(item.Level)))
	writeMarkdownField(&b, "⏱ 告警时间", firstNonEmptyMessage(item.LastTime, item.OccurrenceTime))
	writeMarkdownField(&b, "☁ 告警来源", accountEditionText(item.AccountType))
	writeMarkdownField(&b, "🛡 处置结果", "精准防御自动拦截成功")
	writeMarkdownField(&b, "资产", item.InstanceName)
	writeMarkdownField(&b, "ip", item.PrivateIP)
	writeSuspiciousImportantDetails(&b, payload)
	writeMarkdownField(&b, "描述", firstNonEmptyMessage(detailValue(payload, "描述", "事件描述"), item.Description))
	return b.String()
}
