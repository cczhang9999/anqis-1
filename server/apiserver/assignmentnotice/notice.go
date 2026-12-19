// Package assignmentnotice persists and delivers host reassignment summaries.
package assignmentnotice

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"xops-aegis-guard/pkg/db"
	department "xops-aegis-guard/server/apiserver/department/model"
	device "xops-aegis-guard/server/apiserver/device/model"
)

type Notice struct {
	ID              uint `gorm:"primaryKey"`
	CreatedAt       time.Time
	UpdatedAt       time.Time
	OldDepartmentID uint
	NewDepartmentID uint
	DeviceIDs       string `gorm:"type:longtext"`
	Operator        string
	Status          string `gorm:"type:varchar(32);index"`
	Attempts        int
	NextAttemptAt   time.Time `gorm:"index"`
	LastError       string    `gorm:"type:text"`
	HostCount       int
	AlertCount      int64
	SentAt          *time.Time
}

func (Notice) TableName() string { return "assignment_notices" }

type Change struct{ DeviceID, OldDepartmentID, NewDepartmentID uint }

// Enqueue persists notifications after the assignment commits.
func Enqueue(changes []Change, operator string, now time.Time) error {
	type key struct{ old, new uint }
	groups := map[key][]uint{}
	for _, c := range changes {
		if c.NewDepartmentID != 0 && c.OldDepartmentID != c.NewDepartmentID {
			k := key{c.OldDepartmentID, c.NewDepartmentID}
			groups[k] = append(groups[k], c.DeviceID)
		}
	}
	notices := make([]Notice, 0, len(groups))
	for k, ids := range groups {
		data, err := json.Marshal(ids)
		if err != nil {
			return err
		}
		n := Notice{CreatedAt: now, OldDepartmentID: k.old, NewDepartmentID: k.new, DeviceIDs: string(data), Operator: operator, Status: "pending", NextAttemptAt: now}
		notices = append(notices, n)
	}
	if len(notices) == 0 {
		return nil
	}
	return db.GetOrm().Create(&notices).Error
}

type Sender interface {
	Notify(context.Context, int, string) error
}

var sender Sender

func Init(s Sender) { sender = s }

type host struct {
	ID                      uint
	InstanceName, PrivateIP string
	Count                   int64
}

func message(n Notice, oldName, newName, duty string, hosts []host) string {
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].Count == hosts[j].Count {
			return hosts[i].ID < hosts[j].ID
		}
		return hosts[i].Count > hosts[j].Count
	})
	var total int64
	for _, h := range hosts {
		total += h.Count
	}
	operator := n.Operator
	if operator == "" {
		operator = "资产值班"
	} else if operator != "分组规则自动归属" {
		operator = "资产值班 " + operator
	}
	var b strings.Builder
	fmt.Fprintf(&b, "🔁 资产归属变更通知 · %s → %s\n%s　%s 将 %d 台主机从「%s」调整到「%s」，在「%s」共有 %d 条未确认告警，已转入本部门，不会重复推送至本群，请到页面查看并确认。\n", oldName, newName, n.CreatedAt.Format("2006-01-02 15:04"), operator, len(hosts), oldName, newName, oldName, total)
	for i, h := range hosts {
		if i == 10 {
			fmt.Fprintf(&b, "另有 %d 台未列出\n", len(hosts)-10)
			break
		}
		fmt.Fprintf(&b, "%d. %s · %s · %s → %s · 未确认 %d 条\n", i+1, h.InstanceName, h.PrivateIP, oldName, newName, h.Count)
	}
	duty = strings.TrimSpace(duty)
	if duty != "" && !strings.HasPrefix(duty, "@") {
		duty = "@" + duty
	}
	if duty != "" {
		duty += " "
	}
	fmt.Fprintf(&b, "👉 请 %s到「安骑士安全平台 › 告警确认」查看并确认；如页面上无法查看，请在工作台申请加入本部门。", duty)
	return b.String()
}

// ProcessDue is intended to run under a distributed scheduler lock.
func ProcessDue() error {
	var notices []Notice
	if err := db.GetOrm().Where("status = ? AND next_attempt_at <= ?", "pending", time.Now()).Order("id").Limit(100).Find(&notices).Error; err != nil {
		return err
	}
	for _, n := range notices {
		if err := process(&n); err != nil {
			return err
		}
	}
	return nil
}
func process(n *Notice) error {
	now := time.Now()
	orm := db.GetOrm()
	var ids []uint
	if err := json.Unmarshal([]byte(n.DeviceIDs), &ids); err != nil {
		return err
	}
	var hosts []host
	err := orm.Model(&device.Device{}).Select("devices.id, devices.instance_name, devices.private_ip, COUNT(security_alerts.id) AS count").Joins("JOIN security_alerts ON security_alerts.device_id = devices.id AND security_alerts.status <> ?", "confirmed").Where("devices.id IN ? AND devices.department_id = ?", ids, n.NewDepartmentID).Group("devices.id, devices.instance_name, devices.private_ip").Scan(&hosts).Error
	if err != nil {
		return err
	}
	updates := map[string]interface{}{"host_count": len(hosts)}
	var count int64
	for _, h := range hosts {
		count += h.Count
	}
	updates["alert_count"] = count
	if len(hosts) == 0 {
		updates["status"] = "无需补发"
		return orm.Model(n).Updates(updates).Error
	}
	var dest department.Department
	if err := orm.First(&dest, n.NewDepartmentID).Error; err != nil {
		return err
	}
	if dest.RobotID == 0 {
		updates["status"] = "未发送：未绑定告警群"
		return orm.Model(n).Updates(updates).Error
	}
	oldName := "未分配"
	if n.OldDepartmentID != 0 {
		var old department.Department
		if err := orm.Unscoped().First(&old, n.OldDepartmentID).Error; err != nil {
			return err
		}
		oldName = old.Name
	}
	var sendErr error
	if sender == nil {
		sendErr = fmt.Errorf("notification sender not initialized")
	} else {
		sendErr = sender.Notify(context.Background(), dest.RobotID, message(*n, oldName, dest.Name, string(dest.DutyUserID), hosts))
	}
	if sendErr == nil {
		status := "成功"
		if n.Attempts > 2 {
			status = "补发后成功"
		} else if n.Attempts > 0 {
			status = "重试后成功"
		}
		updates["status"] = status
		updates["sent_at"] = now
		updates["last_error"] = ""
	} else {
		attempts := n.Attempts + 1
		updates["attempts"] = attempts
		updates["last_error"] = sendErr.Error()
		if now.Sub(n.CreatedAt) >= 24*time.Hour {
			updates["status"] = "失败"
		} else {
			delay := 30 * time.Minute
			if attempts == 1 {
				delay = time.Minute
			} else if attempts == 2 {
				delay = 5 * time.Minute
			}
			updates["next_attempt_at"] = now.Add(delay)
		}
	}
	return orm.Model(n).Updates(updates).Error
}
