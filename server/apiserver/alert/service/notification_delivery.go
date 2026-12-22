package service

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"xops-aegis-guard/logger"
	"xops-aegis-guard/pkg/redisstore"
	alertdao "xops-aegis-guard/server/apiserver/alert/dao"
	alertmodel "xops-aegis-guard/server/apiserver/alert/model"
	alerttools "xops-aegis-guard/server/apiserver/alert/tools"
)

const (
	incidentNotificationWindow  = 10 * time.Minute
	maxIncidentNotificationAge  = 72 * time.Hour
	notificationsPerGroupMinute = 20
)

func (s *Service) notifyCollected(ctx context.Context, row *alertmodel.SecurityAlert, payload map[string]any, result alertdao.UpsertResult) {
	if err := s.notifyMessage(ctx, row, payload, "", "", nil, result); err != nil {
		logger.Errorf("queue collected alert notification failed: alert_id=%d error=%v", row.ID, err)
	}
}

func (s *Service) notifyMessage(ctx context.Context, row *alertmodel.SecurityAlert, payload map[string]any, by, note string, confirmedAt *time.Time, result alertdao.UpsertResult) error {
	if s == nil || s.notifier == nil || row == nil {
		return fmt.Errorf("通知服务不可用")
	}
	if !s.notifier.Enabled() {
		return fmt.Errorf("机器人通知未启用")
	}
	if row.AlertType != "custom_incident" {
		keys := hostIdentity(expandMergeFieldList(payload))
		device := s.notificationDevice(ctx, row)
		target := destinationForHost(keys, device)
		return s.deliverAlert(ctx, row, target, target.reason, "", by, note, confirmedAt, result)
	}

	previous := jsonObject(result.PreviousPayload)
	if confirmedAt == nil && !result.NewAlert && !incidentSnapshotAdvanced(payload, previous, result.FirstProviderTime) {
		return nil
	}
	resolved := make(map[incidentDeviceValues]alertDestination)
	resolve := func(keys incidentDeviceValues) alertDestination {
		if target, ok := resolved[keys]; ok {
			return target
		}
		target := destinationForHost(keys, resolveIncidentDevice(row.ProductType, keys))
		resolved[keys] = target
		return target
	}
	// Legacy and details-free events can still use their active, saved host
	// when the snapshot contains no host evidence to split.
	routes := buildIncidentRoutes(payload, resolve)
	if len(routes) == 1 && routes[0].host == (incidentDeviceValues{}) &&
		len(mapSlice(payload["Assets"])) == 0 && len(mapSlice(payload["AlertDetails"])) == 0 && row.DeviceID != 0 {
		if device := s.notificationDevice(ctx, row); device != nil {
			routes[0].alertDestination = destinationForHost(incidentDeviceValues{}, device)
			routes[0].reasons = []string{routes[0].reason}
		}
	}

	prior := make(map[uint]*time.Time)
	knownDetails := make(map[string]*time.Time)
	previousGlobal := result.FirstProviderTime
	if confirmedAt == nil && !result.NewAlert {
		previousGlobal = alerttools.IncidentLatestTime(previous, previousGlobal)
		knownDetails = incidentDetailTimes(previous)
		for _, route := range buildIncidentRoutes(previous, resolve) {
			prior[route.departmentID] = alerttools.IncidentLatestTime(route.payload, result.FirstProviderTime)
		}
	}

	var failures []error
	for _, route := range routes {
		routed := s.incidentRouteRow(row, route)
		if confirmedAt == nil && !incidentRouteIsNew(routed.LastProviderTime, prior[route.departmentID], previousGlobal, route, knownDetails, result.NewAlert, time.Now()) {
			continue
		}
		group := incidentMergeGroup(route, row)
		if err := s.deliverAlert(ctx, routed, route.alertDestination, incidentRouteReasons(route), group, by, note, confirmedAt, result); err != nil {
			failures = append(failures, fmt.Errorf("%s：%w", routeLabel(route.departmentID), err))
		}
	}
	return errors.Join(failures...)
}

// Compare detail times independently so a department can advance while the
// incident-wide maximum stays unchanged.
func incidentSnapshotAdvanced(current, previous map[string]any, first *time.Time) bool {
	old := alerttools.IncidentLatestTime(previous, first)
	latest := alerttools.IncidentLatestTime(current, first)
	if latest != nil && (old == nil || latest.After(*old)) {
		return true
	}
	oldDetails := incidentDetailTimes(previous)
	for _, detail := range mapSlice(current["AlertDetails"]) {
		id, occurrence := incidentAlertUUID(detail), alerttools.IncidentDetailTime(detail)
		prior, seen := oldDetails[id]
		if occurrence != nil && id != "" && (!seen || prior == nil || occurrence.After(*prior)) {
			return true
		}
	}
	return false
}

func incidentDetailTimes(payload map[string]any) map[string]*time.Time {
	result := make(map[string]*time.Time)
	for _, detail := range mapSlice(payload["AlertDetails"]) {
		if id := incidentAlertUUID(detail); id != "" {
			at := alerttools.IncidentDetailTime(detail)
			if old := result[id]; old == nil || (at != nil && at.After(*old)) {
				result[id] = at
			}
		}
	}
	return result
}

func incidentRouteIsNew(current, previous, previousGlobal *time.Time, route incidentRoute, knownDetails map[string]*time.Time, isNew bool, now time.Time) bool {
	if current != nil && now.Sub(*current) > maxIncidentNotificationAge {
		return false
	}
	if isNew {
		return true
	}
	if current == nil || (previous != nil && !current.After(*previous)) {
		return false
	}
	// A route can change because a host was regrouped. Previously seen
	// details must not trigger another notification after a routing change.
	hasTimedID := false
	for _, detail := range mapSlice(route.payload["AlertDetails"]) {
		id, occurrence := incidentAlertUUID(detail), alerttools.IncidentDetailTime(detail)
		if id == "" || occurrence == nil {
			continue
		}
		hasTimedID = true
		prior, seen := knownDetails[id]
		if (!seen || prior == nil || occurrence.After(*prior)) && (previous == nil || occurrence.After(*previous)) {
			return true
		}
	}
	return !hasTimedID && (previous != nil || previousGlobal == nil || current.After(*previousGlobal))
}

func incidentMergeGroup(route incidentRoute, row *alertmodel.SecurityAlert) string {
	if route.multiHost {
		return ""
	}
	host := route.host
	key := firstNonEmptyMessage(host.uuid, host.instanceID, host.instanceName, host.privateIP)
	rule := directValue(route.payload, "RuleId", "RuleID", "RuleName", "IncidentName")
	if rule == "" {
		rule = row.Title
	}
	if key == "" || rule == "" {
		return ""
	}
	return makeFingerprint(row.ProductType, key, rule)
}

func (s *Service) deliverAlert(ctx context.Context, row *alertmodel.SecurityAlert, target alertDestination, reason, group, by, note string, confirmedAt *time.Time, result alertdao.UpsertResult) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var deviceID uint
	if target.device != nil {
		deviceID = target.device.ID
	}
	robotID, duty, err := resolveNotifyTarget(row.ID, deviceID, target.departmentID)
	if err != nil {
		return err
	}
	message := s.alertGroupMessage(row, target.device, by, note, confirmedAt)
	if reason != "" {
		message += "\n" + s.maskMessage(reason)
	}
	message = appendDutyMention(message, duty)
	item := redisstore.Notification{AlertID: row.ID, AlertType: row.AlertType, DeviceID: deviceID, DepartmentID: target.departmentID, RobotID: robotID, Title: row.Title}
	if confirmedAt != nil {
		return s.sendNotification(ctx, item, message)
	}
	if !result.NewAlert {
		first := result.FirstProviderTime
		if first == nil {
			first = row.FirstProviderTime
		}
		if first != nil && row.LastProviderTime != nil && row.LastProviderTime.After(*first) && (result.NewOccurrence || result.ProviderTimeChanged || row.AlertType == "custom_incident") {
			message = "再次出现，首次发生于 " + timeText(first) + "\n" + message
		}
	}
	item.ID = makeFingerprint(row.Fingerprint, robotID, target.departmentID, time.Now().UnixNano())
	item.Text = message
	var mergeWindow time.Duration
	if group != "" {
		group = makeFingerprint(robotID, target.departmentID, group)
		mergeWindow = incidentNotificationWindow
	}
	return s.cursor.QueueNotification(ctx, item, row.Fingerprint, group, result.NewAlert, repeatedNotificationInterval, mergeWindow)
}

func (s *Service) sendNotification(ctx context.Context, item redisstore.Notification, message string) error {
	route := "department"
	if item.DepartmentID == 0 {
		route = "fallback"
	}
	logger.Infof("routing alert notification: alert_id=%d alert_type=%s device_id=%d department_id=%d route=%s im_id=%d", item.AlertID, item.AlertType, item.DeviceID, item.DepartmentID, route, item.RobotID)
	return s.notifier.Notify(ctx, item.RobotID, message)
}

// flushCollectedNotifications reserves the last available slot for an overflow
// summary when the current batch would exceed the group's minute limit.
func (s *Service) flushCollectedNotifications(ctx context.Context) error {
	if !s.notifier.Enabled() {
		return nil
	}
	ready, err := s.cursor.ReadyNotifications(ctx, time.Now())
	if err != nil {
		return err
	}
	// 升级前已入队的拦截告警也只记录日志，不再发送到机器人群。
	var failures []error
	pending := ready[:0]
	for _, item := range ready {
		if item.AlertType == blockedCursor {
			logger.Infof("queued aliyun blocked alert: %s", s.maskMessage(item.Text))
			if err := s.cursor.AckNotifications(ctx, item.ID); err != nil {
				failures = append(failures, err)
			}
			continue
		}
		pending = append(pending, item)
	}
	ready = pending
	sort.Slice(ready, func(i, j int) bool {
		if ready[i].Due == ready[j].Due {
			return ready[i].ID < ready[j].ID
		}
		return ready[i].Due < ready[j].Due
	})
	groups := make(map[int][]redisstore.Notification)
	for _, item := range ready {
		groups[item.RobotID] = append(groups[item.RobotID], item)
	}
	for robotID, items := range groups {
		slots, err := s.cursor.ReserveNotificationSlots(ctx, robotID, 0, notificationsPerGroupMinute)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if slots <= 0 {
			continue
		}
		direct := len(items)
		if slots < len(items) {
			direct = slots - 1
		}
		for _, item := range items[:direct] {
			message := item.Text
			if item.Count > 1 {
				message = fmt.Sprintf("10 分钟内 %d 次\n%s", item.Count, message)
			}
			reserved, err := s.cursor.ReserveNotificationSlots(ctx, robotID, 1, notificationsPerGroupMinute)
			if err != nil {
				failures = append(failures, err)
				continue
			}
			if reserved == 0 {
				break
			}
			if err := s.sendNotification(ctx, item, message); err != nil {
				failures = append(failures, err)
			} else if err := s.cursor.AckNotifications(ctx, item.ID); err != nil {
				failures = append(failures, err)
			}
		}
		// 拦截告警需要逐条发送正文，超限的留在队列里下一分钟再发。
		var overflow []redisstore.Notification
		for _, item := range items[direct:] {
			if item.AlertType != blockedCursor {
				overflow = append(overflow, item)
			}
		}
		if len(overflow) > 0 {
			reserved, err := s.cursor.ReserveNotificationSlots(ctx, robotID, 1, notificationsPerGroupMinute)
			if err != nil {
				failures = append(failures, err)
				continue
			}
			if reserved == 0 {
				continue
			}
			if err := s.sendOverflowSummary(ctx, robotID, overflow); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

func (s *Service) sendOverflowSummary(ctx context.Context, robotID int, items []redisstore.Notification) error {
	total := 0
	ids := make([]string, 0, len(items))
	var details strings.Builder
	for i, item := range items {
		total += item.Count
		ids = append(ids, item.ID)
		if i < 10 {
			fmt.Fprintf(&details, "\n• %s（告警 %d，%d 次）", item.Title, item.AlertID, item.Count)
		}
	}
	if remaining := len(items) - 10; remaining > 0 {
		fmt.Fprintf(&details, "\n另有 %d 项，详见告警列表", remaining)
	}
	message := fmt.Sprintf("告警限频汇总：%d 项，共 %d 次%s", len(items), total, details.String())
	logger.Infof("routing alert summary: im_id=%d items=%d occurrences=%d", robotID, len(items), total)
	if err := s.notifier.Notify(ctx, robotID, s.maskMessage(message)); err != nil {
		return err
	}
	// Acknowledge in bounded chunks to keep the Lua argument list manageable.
	for start := 0; start < len(ids); start += 500 {
		end := start + 500
		if end > len(ids) {
			end = len(ids)
		}
		if err := s.cursor.AckNotifications(ctx, ids[start:end]...); err != nil {
			return err
		}
	}
	return nil
}
