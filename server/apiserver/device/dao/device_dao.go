package dao

import (
	"context"
	"errors"
	"strings"
	"time"

	"xops-aegis-guard/logger"
	"xops-aegis-guard/pkg/db"
	alertmodel "xops-aegis-guard/server/apiserver/alert/model"
	"xops-aegis-guard/server/apiserver/assignmentnotice"
	"xops-aegis-guard/server/apiserver/device/model"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func IsNotFound(err error) bool { return errors.Is(err, gorm.ErrRecordNotFound) }

func Upsert(ctx context.Context, device *model.Device) error {
	var existing model.Device
	orm := db.GetOrm().WithContext(ctx)
	// 唯一索引包含已软删除的行，所以这里必须连同已删除的记录一起查：设备被
	// 同步清理后又在安骑士里出现时，恢复原记录而不是新建（否则会唯一键冲突）。
	err := orm.Unscoped().Where("provider = ? AND account_type = ? AND aliyun_uuid = ?", device.Provider, device.AccountType, device.AliyunUUID).First(&existing).Error
	if err == gorm.ErrRecordNotFound {
		return orm.Create(device).Error
	}
	if err != nil {
		return err
	}
	updates := map[string]interface{}{
		"instance_id": device.InstanceID,
		"private_ip":  device.PrivateIP,
		"os_name":     device.OSName,
	}
	// Security Center can intermittently omit InstanceName from an asset
	// snapshot. Do not erase a name already learned from an earlier sync.
	if strings.TrimSpace(device.InstanceName) != "" {
		updates["instance_name"] = device.InstanceName
	}
	if existing.DeletedAt.Valid {
		updates["deleted_at"] = nil
	}
	return orm.Unscoped().Model(&existing).Updates(updates).Error
}

// ListByAccount 返回某个来源和账号类型下的全部（未删除）设备。
func ListByAccount(ctx context.Context, provider, accountType string) ([]model.Device, error) {
	var rows []model.Device
	err := db.GetOrm().WithContext(ctx).Where("provider = ? AND account_type = ?", provider, accountType).Order("id ASC").Find(&rows).Error
	return rows, err
}

// DeleteByIDs 在同一事务中解除告警关联并软删除设备。
func DeleteByIDs(ctx context.Context, ids []uint) error {
	if len(ids) == 0 {
		return nil
	}
	return db.GetOrm().WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for start := 0; start < len(ids); start += 500 {
			end := start + 500
			if end > len(ids) {
				end = len(ids)
			}
			batch := ids[start:end]
			var devices []model.Device
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id").
				Where("id IN ?", batch).Order("id").Find(&devices).Error; err != nil {
				return err
			}
			if err := tx.Model(&alertmodel.SecurityAlert{}).Where("device_id IN ?", batch).
				UpdateColumn("device_id", 0).Error; err != nil {
				return err
			}
			if err := tx.Where("id IN ?", batch).Delete(&model.Device{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func List(limit, offset int, keyword, ip string, departmentID *uint, source string) ([]model.Device, int64, error) {
	query := db.GetOrm().Model(&model.Device{})
	if keyword != "" {
		like := "%" + keyword + "%"
		// The UI's keyword field is for host / instance names. Keep IPs in the
		// dedicated IP filter and avoid matching internal IDs or cloud UUIDs,
		// which can otherwise return hosts whose displayed name is unrelated.
		query = query.Where("instance_name LIKE ?", like)
	}
	if ip != "" {
		like := "%" + ip + "%"
		query = query.Where("private_ip LIKE ?", like)
	}
	if departmentID != nil {
		query = query.Where("department_id = ?", *departmentID)
	}
	switch source {
	case "unassigned":
		query = query.Where("department_id = ?", 0)
	case model.AssignSourceRule, model.AssignSourceManual:
		query = query.Where("department_id > ? AND assign_source = ?", 0, source)
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var rows []model.Device
	err := query.Order("id DESC").Limit(limit).Offset(offset).Find(&rows).Error
	return rows, total, err
}

func Stats() (total, assigned, unassigned int64, err error) {
	base := db.GetOrm().Session(&gorm.Session{NewDB: true}).Model(&model.Device{})
	if err = base.Count(&total).Error; err != nil {
		return
	}
	if err = db.GetOrm().Session(&gorm.Session{NewDB: true}).Model(&model.Device{}).Where("department_id > 0").Count(&assigned).Error; err != nil {
		return
	}
	if err = db.GetOrm().Session(&gorm.Session{NewDB: true}).Model(&model.Device{}).Where("department_id = 0").Count(&unassigned).Error; err != nil {
		return
	}
	return
}

func All() ([]model.Device, error) {
	var rows []model.Device
	err := db.GetOrm().Order("id DESC").Find(&rows).Error
	return rows, err
}

type ProtectionReportDepartment struct {
	AccountType    string
	AliyunUUID     string
	DepartmentID   uint
	DepartmentName string
}

func ProtectionReportDepartments(ctx context.Context) ([]ProtectionReportDepartment, error) {
	var rows []ProtectionReportDepartment
	err := db.GetOrm().WithContext(ctx).Model(&model.Device{}).
		Select("devices.account_type, devices.aliyun_uuid, devices.department_id, COALESCE(departments.name, '') AS department_name").
		Joins("LEFT JOIN departments ON departments.id = devices.department_id AND departments.deleted_at IS NULL").
		Where("devices.provider = ?", "aliyun").Scan(&rows).Error
	return rows, err
}

// ListByDepartments 返回这些部门下的主机，以及未分组主机。部门列表为空时不查表。
func ListByDepartments(departmentIDs []uint) ([]model.Device, error) {
	if len(departmentIDs) == 0 {
		return []model.Device{}, nil
	}
	var rows []model.Device
	err := db.GetOrm().Where("department_id = ? OR department_id IN ?", 0, departmentIDs).Order("id DESC").Find(&rows).Error
	return rows, err
}

func Simple() ([]model.DeviceSimple, error) {
	var rows []model.DeviceSimple
	err := db.GetOrm().Model(&model.Device{}).
		Select("id, instance_name AS name, private_ip, department_id").
		Order("id DESC").Find(&rows).Error
	return rows, err
}

// ListAlertScopeIDs 返回满足告警筛选和可见范围的设备 ID。告警模块使用
// 该结果限制 security_alerts，避免在告警列表 SQL 中关联 devices 表。
func ListAlertScopeIDs(keyword, ip string, departmentID *uint, deviceID uint, allowedDepartmentIDs []uint) ([]uint, error) {
	query := db.GetOrm().Model(&model.Device{})
	if len(allowedDepartmentIDs) == 0 {
		query = query.Where("department_id = 0")
	} else {
		query = query.Where("department_id = 0 OR department_id IN ?", allowedDepartmentIDs)
	}
	if departmentID != nil {
		query = query.Where("department_id = ?", *departmentID)
	}
	if deviceID != 0 {
		query = query.Where("id = ?", deviceID)
	}
	if keyword != "" {
		like := "%" + keyword + "%"
		query = query.Where("instance_name LIKE ? OR instance_id LIKE ? OR private_ip LIKE ?", like, like, like)
	}
	if ip != "" {
		query = query.Where("private_ip LIKE ?", "%"+ip+"%")
	}
	ids := make([]uint, 0)
	err := query.Order("id DESC").Pluck("id", &ids).Error
	return ids, err
}

// ListByIDs 批量读取当前告警页需要展示的设备资料。
func ListByIDs(ids []uint) ([]model.Device, error) {
	if len(ids) == 0 {
		return []model.Device{}, nil
	}
	var rows []model.Device
	err := db.GetOrm().Where("id IN ?", ids).Find(&rows).Error
	return rows, err
}

func Get(id uint) (*model.Device, error) {
	var row model.Device
	err := db.GetOrm().First(&row, id).Error
	return &row, err
}

func Save(row *model.Device) error { return db.GetOrm().Save(row).Error }

func Delete(id uint) error { return DeleteByIDs(context.Background(), []uint{id}) }

func Find(accountType, uuid, instanceID, name, privateIP string) (*model.Device, error) {
	steps := []struct{ field, value string }{
		{"aliyun_uuid", uuid},
		{"instance_id", instanceID},
		{"instance_name", name},
		{"private_ip", privateIP},
	}
	for _, scope := range []string{accountType, ""} {
		for _, step := range steps {
			if strings.TrimSpace(step.value) == "" {
				continue
			}
			query := db.GetOrm().Where("provider = ? AND "+step.field+" = ?", "aliyun", strings.TrimSpace(step.value))
			if scope != "" {
				query = query.Where("account_type = ?", scope)
			}
			var rows []model.Device
			if err := query.Limit(2).Find(&rows).Error; err != nil {
				return nil, err
			}
			if len(rows) == 1 {
				logger.Infof("alert device matched: alert_account=%s device_account=%s device_id=%d field=%s", accountType, rows[0].AccountType, rows[0].ID, step.field)
				return &rows[0], nil
			}
		}
		if accountType == "" {
			break
		}
	}
	return nil, gorm.ErrRecordNotFound
}

// SourceStats 按归属来源统计主机数，供分组规则页的统计卡使用。
func SourceStats() (rule, manual, unassigned int64, err error) {
	if err = db.GetOrm().Session(&gorm.Session{NewDB: true}).Model(&model.Device{}).
		Where("department_id > 0 AND assign_source = ?", model.AssignSourceRule).Count(&rule).Error; err != nil {
		return
	}
	if err = db.GetOrm().Session(&gorm.Session{NewDB: true}).Model(&model.Device{}).
		Where("department_id > 0 AND assign_source = ?", model.AssignSourceManual).Count(&manual).Error; err != nil {
		return
	}
	if err = db.GetOrm().Session(&gorm.Session{NewDB: true}).Model(&model.Device{}).
		Where("department_id = ?", 0).Count(&unassigned).Error; err != nil {
		return
	}
	return
}

// ListUnassigned 返回仍待分组的主机。
func ListUnassigned(ctx context.Context) ([]model.Device, error) {
	var rows []model.Device
	err := db.GetOrm().WithContext(ctx).Where("department_id = ?", 0).Order("id ASC").Find(&rows).Error
	return rows, err
}

// ListGroupingCandidates 同时读取未分配主机及需要复核的自动/无来源归属。
func ListGroupingCandidates() ([]model.Device, error) {
	var rows []model.Device
	err := db.GetOrm().Where("department_id = ? OR assign_source IN ?", 0, []string{model.AssignSourceRule, ""}).
		Order("id ASC").Find(&rows).Error
	return rows, err
}

// RuleAssignment 描述一次规则归属落库。
type RuleAssignment struct {
	DeviceID     uint
	InstanceName string
	PrivateIP    string
	DepartmentID uint
	RuleID       uint
	RuleName     string
}

// ApplyRuleAssignments 在同一事务中清理失效归属，再批量写入匹配结果。
// 清理时核对快照，分配时锁定并复核名称和 IP，避免覆盖并发人工分配或设备变化。
func ApplyRuleAssignments(ctx context.Context, assignments []RuleAssignment, stale []model.Device, assignedAt time.Time) (int64, int64, error) {
	if len(assignments) == 0 && len(stale) == 0 {
		return 0, 0, nil
	}
	grouped := make(map[uint][]RuleAssignment)
	for _, item := range assignments {
		key := item.RuleID
		grouped[key] = append(grouped[key], item)
	}
	var updated, cleared int64
	var changes []assignmentnotice.Change
	err := db.GetOrm().WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		oldDepartments := map[uint]uint{}
		for _, device := range stale {
			result := tx.Model(&model.Device{}).Where(map[string]interface{}{
				"id": device.ID, "department_id": device.DepartmentID,
				"assign_source": device.AssignSource, "assign_rule_id": device.AssignRuleID,
				"updated_at": device.UpdatedAt,
			}).Where("BINARY instance_name = ? AND BINARY private_ip = ?", device.InstanceName, device.PrivateIP).Updates(assignFields(0, ""))
			if result.Error != nil {
				return result.Error
			}
			cleared += result.RowsAffected
			if result.RowsAffected > 0 {
				oldDepartments[device.ID] = device.DepartmentID
			}
		}
		for _, items := range grouped {
			ids := make([]uint, 0, len(items))
			snapshots := make(map[uint]RuleAssignment, len(items))
			for _, item := range items {
				ids = append(ids, item.DeviceID)
				snapshots[item.DeviceID] = item
			}
			first := items[0]
			for start := 0; start < len(ids); start += 500 {
				end := start + 500
				if end > len(ids) {
					end = len(ids)
				}
				var current []model.Device
				if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
					Select("id, instance_name, private_ip").Where("id IN ? AND department_id = ?", ids[start:end], 0).
					Find(&current).Error; err != nil {
					return err
				}
				validIDs := make([]uint, 0, len(current))
				for _, device := range current {
					snapshot := snapshots[device.ID]
					if device.InstanceName == snapshot.InstanceName && device.PrivateIP == snapshot.PrivateIP {
						validIDs = append(validIDs, device.ID)
					}
				}
				if len(validIDs) == 0 {
					continue
				}
				result := tx.Model(&model.Device{}).
					Where("id IN ? AND department_id = ?", validIDs, 0).
					Updates(map[string]interface{}{
						"department_id":    first.DepartmentID,
						"assign_source":    model.AssignSourceRule,
						"assign_rule_id":   first.RuleID,
						"assign_rule_name": first.RuleName,
						"assign_operator":  "",
						"assigned_at":      assignedAt,
					})
				if result.Error != nil {
					return result.Error
				}
				updated += result.RowsAffected
				for _, id := range validIDs {
					changes = append(changes, assignmentnotice.Change{DeviceID: id, OldDepartmentID: oldDepartments[id], NewDepartmentID: first.DepartmentID})
				}
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	if err := assignmentnotice.Enqueue(changes, "分组规则自动归属", assignedAt); err != nil {
		logger.Errorf("enqueue rule assignment notices failed: %v", err)
	}
	return updated, cleared, nil
}

// AssignDepartment 人工分配主机到部门；departmentID 为 0 表示交还给规则。
func AssignDepartment(id, departmentID uint, operator string) (bool, error) {
	return BatchAssignDepartment([]uint{id}, departmentID, operator)
}

// BatchAssignDepartment locks the previous owners and queues notices after the assignment commits.
func BatchAssignDepartment(ids []uint, departmentID uint, operator string) (bool, error) {
	var notificationPending bool
	var changes []assignmentnotice.Change
	err := db.GetOrm().Transaction(func(tx *gorm.DB) error {
		var devices []model.Device
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id IN ?", ids).Order("id").Find(&devices).Error; err != nil {
			return err
		}
		changes = make([]assignmentnotice.Change, 0, len(devices))
		for _, d := range devices {
			changes = append(changes, assignmentnotice.Change{DeviceID: d.ID, OldDepartmentID: d.DepartmentID, NewDepartmentID: departmentID})
		}
		var changedIDs []uint
		for _, change := range changes {
			if change.NewDepartmentID != 0 && change.OldDepartmentID != change.NewDepartmentID {
				changedIDs = append(changedIDs, change.DeviceID)
			}
		}
		if len(changedIDs) > 0 {
			var count int64
			if err := tx.Table("security_alerts").Where("device_id IN ? AND status <> ?", changedIDs, "confirmed").Count(&count).Error; err != nil {
				return err
			}
			notificationPending = count > 0
		}
		if err := tx.Model(&model.Device{}).Where("id IN ?", ids).Updates(assignFields(departmentID, operator)).Error; err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if err := assignmentnotice.Enqueue(changes, operator, time.Now()); err != nil {
		logger.Errorf("enqueue manual assignment notices failed: %v", err)
		return false, nil
	}
	return notificationPending, nil
}

// assignFields 生成归属字段：部门为空时清空来源，交给下一次规则执行。
func assignFields(departmentID uint, operator string) map[string]interface{} {
	if departmentID == 0 {
		return map[string]interface{}{
			"department_id":    uint(0),
			"assign_source":    "",
			"assign_rule_id":   uint(0),
			"assign_rule_name": "",
			"assign_operator":  "",
			"assigned_at":      nil,
		}
	}
	return map[string]interface{}{
		"department_id":    departmentID,
		"assign_source":    model.AssignSourceManual,
		"assign_rule_id":   uint(0),
		"assign_rule_name": "",
		"assign_operator":  operator,
		"assigned_at":      time.Now(),
	}
}
