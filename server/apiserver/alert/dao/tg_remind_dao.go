package dao

import (
	"time"

	"xops-aegis-guard/pkg/db"
	"xops-aegis-guard/server/apiserver/alert/model"
)

// TGCandidate 是一条超时未确认的告警及其本轮未确认的起点时间。
type TGCandidate struct {
	model.SecurityAlert `gorm:"embedded"`
	PendingSince        time.Time `gorm:"column:pending_since"`
}

// ListOverdueUnconfirmed 返回超时未确认的告警：状态未确认，且最早一条未确认明细的
// 入库时间不晚于 overdueBefore。设备属于该部门，或是 Cloud SIEM 事件（可能跨部门，
// 由调用方再按主机拆分判断）。lastSeenAfter 限制只看近期仍在出现的告警，避免历史存量。
func ListOverdueUnconfirmed(departmentID uint, overdueBefore, lastSeenAfter time.Time, limit int) ([]TGCandidate, error) {
	const pendingSince = "(SELECT MIN(o.occurred_at) FROM security_alert_occurrences o WHERE o.alert_id = security_alerts.id AND o.confirmed_at IS NULL)"
	var rows []TGCandidate
	err := db.GetOrm().Model(&model.SecurityAlert{}).
		Select("security_alerts.*, "+pendingSince+" AS pending_since").
		Joins("LEFT JOIN devices ON devices.id = security_alerts.device_id AND devices.deleted_at IS NULL").
		Where("security_alerts.status <> ?", "confirmed").
		Where("security_alerts.severity IN ?", []string{"medium", "suspicious", "high", "serious"}).
		Where("security_alerts.last_seen_at >= ?", lastSeenAfter).
		Where("(devices.department_id = ? OR security_alerts.alert_type = ?)", departmentID, "custom_incident").
		Where(pendingSince+" <= ?", overdueBefore).
		Order("security_alerts.id").
		Limit(limit).
		Find(&rows).Error
	return rows, err
}
