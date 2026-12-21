package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"strings"
	"regexp"
	"xops-aegis-guard/logger"
	alertdao "xops-aegis-guard/server/apiserver/alert/dao"
	alertmodel "xops-aegis-guard/server/apiserver/alert/model"
	departmentdao "xops-aegis-guard/server/apiserver/department/dao"
	departmentmodel "xops-aegis-guard/server/apiserver/department/model"
	devicedao "xops-aegis-guard/server/apiserver/device/dao"
	devicemodel "xops-aegis-guard/server/apiserver/device/model"
	jsonutil "xops-aegis-guard/util/json"
)

// 部门 TG 提醒：部门绑定了 TG 告警群（departments.tg_robot_id）时，定时扫描该部门
// 超过 30 分钟仍无人确认的告警，脱敏后发到 TG 群，之后每 30 分钟提醒一次直到确认。
// 原部门群的发送、确认和可见成员逻辑不变；没绑定 TG 群的部门不受影响。

const (
	tgRemindAfter = 30 * time.Minute
	tgLookback    = 24 * time.Hour // 只看近 24 小时仍在出现的告警，避免上线时历史存量刷屏
	tgMaxPerScan  = 30
	// 连续失败达到该次数就放弃本轮，等下一次扫描。
	tgMaxConsecutiveFailures = 3
	tgCandidateScan          = 1000
)

// RemindUnconfirmedToTG 执行一次扫描。调用方负责分布式锁。
func RemindUnconfirmedToTG() error {
	if instance == nil {
		return errors.New("alert service is not initialized")
	}
	return instance.remindUnconfirmedToTG(time.Now())
}

func (s *Service) remindUnconfirmedToTG(now time.Time) error {
	if s.notifier == nil || !s.notifier.Enabled() {
		return nil
	}
	departments, err := departmentdao.ListWithTGRobot()
	if err != nil {
		return fmt.Errorf("list departments with tg group: %w", err)
	}
	for _, dept := range departments {
		if err := s.remindDepartment(dept, now); err != nil {
			logger.Errorf("tg remind failed: department_id=%d error=%v", dept.ID, err)
		}
	}
	return nil
}

func (s *Service) remindDepartment(dept departmentmodel.Department, now time.Time) error {
	rows, err := alertdao.ListOverdueUnconfirmed(dept.ID, now.Add(-tgRemindAfter), now.Add(-tgLookback), tgCandidateScan)
	if err != nil {
		return fmt.Errorf("list overdue alerts: %w", err)
	}
	sent, skipped, failed, consecutiveFailed := 0, 0, 0, 0
	for i := range rows {
		if sent >= tgMaxPerScan {
			break
		}
		// TG 通道不可用时不要逐条等待超时，避免扫描耗时超过分布式锁有效期。
		if consecutiveFailed >= tgMaxConsecutiveFailures {
			logger.Warnf("tg remind aborted after consecutive failures: department_id=%d", dept.ID)
			break
		}
		row := rows[i].SecurityAlert
		key := fmt.Sprintf("%d:%d", dept.ID, row.ID)
		due, err := s.cursor.TGRemindDue(key)
		if err != nil || !due {
			if err != nil {
				logger.Warnf("tg remind state unavailable: alert_id=%d error=%v", row.ID, err)
			}
			continue
		}
		msgRow, device, ok := s.tgMirrorTarget(&row, dept.ID)
		if !ok {
			// 不属于该部门的跨部门事件：记一笔，30 分钟内不再重复解析，避免每轮都查库。
			skipped++
			if err := s.cursor.MarkTGReminded(key, tgRemindAfter); err != nil {
				logger.Warnf("tg remind save skip state failed: alert_id=%d error=%v", row.ID, err)
			}
			continue
		}
		message := tgMaskMessage(
			formatTGAlertTimes(s.alertGroupMessage(msgRow, device, "", "", nil)),
			tgKnownFromDevice(device),
		)
		message = fmt.Sprintf("⏰ 超过%d分钟无人确认（已持续 %d 分钟）\n%s",
			int(tgRemindAfter.Minutes()), int(now.Sub(rows[i].PendingSince).Minutes()), message)
		if err := s.notifier.Notify(context.Background(), int(*dept.TGRobotID), message); err != nil {
			failed++
			consecutiveFailed++
			logger.Warnf("tg remind send failed: alert_id=%d error=%v", row.ID, err)
			continue
		}
		sent++
		consecutiveFailed = 0
		if err := s.cursor.MarkTGReminded(key, tgRemindAfter); err != nil {
			// 已发出但状态没记录，下一轮会重复提醒一次，只记录日志。
			logger.Errorf("tg remind save state failed: alert_id=%d error=%v", row.ID, err)
		}
	}
	logger.Infof("tg remind scan done: department_id=%d overdue=%d sent=%d skipped=%d failed=%d", dept.ID, len(rows), sent, skipped, failed)
	return nil
}

// tgMirrorTarget 判断告警是否属于目标部门，返回用于生成消息的告警副本和主机。
// Cloud SIEM 事件跨部门时，只取目标部门主机对应的那一部分内容。
func (s *Service) tgMirrorTarget(row *alertmodel.SecurityAlert, departmentID uint) (*alertmodel.SecurityAlert, *devicemodel.Device, bool) {
	if row.AlertType == "custom_incident" && strings.TrimSpace(row.LastPayload) != "" {
		payload := make(map[string]any)
		if jsonutil.Unmarshal([]byte(row.LastPayload), &payload) == nil {
			routes := buildIncidentRoutes(payload, func(keys incidentDeviceValues) alertDestination {
				return destinationForHost(keys, resolveIncidentDevice(row.ProductType, keys))
			})
			for _, route := range routes {
				if route.departmentID == departmentID {
					return s.incidentRouteRow(row, route), route.device, true
				}
			}
			if len(routes) > 0 {
				return nil, nil, false
			}
		}
	}

	device := tgMirrorDevice(row)
	if device == nil || device.DepartmentID != departmentID {
		return nil, nil, false
	}
	return row, device, true
}

// tgMirrorDevice 只做本地查询，不触发云端接口，避免每 5 分钟重复调用。
func tgMirrorDevice(row *alertmodel.SecurityAlert) *devicemodel.Device {
	if row.DeviceID != 0 {
		if device, err := devicedao.Get(row.DeviceID); err == nil && device != nil {
			return device
		}
	}
	if row.AlertType != "custom_incident" || strings.TrimSpace(row.LastPayload) == "" {
		return nil
	}
	payload := make(map[string]any)
	if err := jsonutil.Unmarshal([]byte(row.LastPayload), &payload); err != nil {
		return nil
	}
	return resolveIncidentDevice(row.ProductType, hostIdentity(payload))
}

func tgKnownFromDevice(device *devicemodel.Device) tgKnownValues {
	if device == nil {
		return tgKnownValues{}
	}
	return tgKnownValues{
		InstanceName: device.InstanceName, PrivateIP: device.PrivateIP,
		InstanceID: device.InstanceID, UUID: device.AliyunUUID, OSName: device.OSName,
	}
}

var tgAlertTimestamp = regexp.MustCompile(
	`\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})`,
)

// formatTGAlertTimes 将 TG 消息中的带时区时间转换为北京时间。
func formatTGAlertTimes(message string) string {
	lines := strings.Split(message, "\n")
	location := time.FixedZone("UTC+8", 8*60*60)

	for i, line := range lines {
		// 只处理包含“时间”的行。
		if !strings.Contains(line, "时间") {
			continue
		}

		lines[i] = tgAlertTimestamp.ReplaceAllStringFunc(line, func(value string) string {
			parsed, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return value
			}
			return parsed.In(location).Format(time.DateTime)
		})
	}

	return strings.Join(lines, "\n")
}
