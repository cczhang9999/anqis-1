package service

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"xops-aegis-guard/logger"
	alertmodel "xops-aegis-guard/server/apiserver/alert/model"
	devicedao "xops-aegis-guard/server/apiserver/device/dao"
	devicemodel "xops-aegis-guard/server/apiserver/device/model"
	jsonutil "xops-aegis-guard/util/json"

	"xops-aegis-guard/pkg/aliyun"
)

// Cloud SIEM 事件（custom_incident）可以聚合多台主机上的告警。分组系统是按主机
// 归属部门的，所以发送前要把事件里的告警明细和资产按“主机 → 部门”拆开：
// 每个部门群只收到自己主机的内容，未分组主机的内容进入未分组默认群。
//
// 归属规则（按优先级）：
//  1. 告警明细的 AlertUuid 与资产的 AlertUuid 相同：使用该资产对应的主机；
//  2. 告警明细自身带有的主机信息（uuid / 实例 ID / 主机名 / 内网 IP）；
//  3. 以上都没有时视为“无法归属”，该内容会随每个部门的消息一起发送，
//     宁可多发也不丢失；全部都无法归属时不拆分，沿用原有的单条发送。

// incidentHostResolver 把 Cloud SIEM 记录里的主机标识映射为分组系统里的主机，
// 找不到时返回 nil。
type incidentHostResolver func(accountType string, values incidentDeviceValues) *devicemodel.Device

// incidentRoute 是发往同一个部门群的那一部分事件内容。
type incidentRoute struct {
	// departmentID 为 0 表示未分组，发往默认群。
	departmentID uint
	// device 是该部门内第一台命中的主机，用于补全资产信息和日志。
	device  *devicemodel.Device
	payload map[string]any
}

// incidentSegment 是同一台主机名下的告警明细与资产。
type incidentSegment struct {
	device *devicemodel.Device
	alerts []map[string]any
	assets []map[string]any
}

// incidentAlertTime 返回事件最近一次更新时间（毫秒），缺失时回退到创建时间。
func incidentAlertTime(item aliyun.Incident) int64 {
	if item.UpdateTime > 0 {
		return item.UpdateTime
	}
	return item.CreateTime
}

// withLatestIncidentTime 把已保存消息中的“告警时间”替换为最近更新时间。
func withLatestIncidentTime(message string, latest time.Time) string {
	const label = "⏱ 告警时间："
	lines := strings.Split(message, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		bold := strings.HasPrefix(trimmed, "**") && strings.HasSuffix(trimmed, "**") && len(trimmed) > 4
		if bold {
			trimmed = strings.TrimSuffix(strings.TrimPrefix(trimmed, "**"), "**")
		}
		if !strings.HasPrefix(trimmed, label) {
			continue
		}
		replaced := label + latest.Local().Format(time.DateTime)
		if bold {
			replaced = "**" + replaced + "**"
		}
		lines[i] = replaced
		break
	}
	return strings.Join(lines, "\n")
}

// incidentFromRow 用保存的快照还原 buildIncidentAlertMessage 需要的事件信息。
func incidentFromRow(row *alertmodel.SecurityAlert, payload map[string]any) aliyun.Incident {
	item := aliyun.Incident{
		AccountType: row.ProductType,
		ProviderID:  row.ProviderAlertID,
		Title:       row.Title,
		Level:       row.Severity,
		CreateTime:  int64Value(payload["CreateTime"]),
		UpdateTime:  int64Value(payload["UpdateTime"]),
		Payload:     payload,
		Assets:      mapSlice(payload["Assets"]),
	}
	if item.CreateTime == 0 && row.FirstProviderTime != nil {
		item.CreateTime = row.FirstProviderTime.UnixMilli()
	}
	if item.UpdateTime == 0 && row.LastProviderTime != nil {
		item.UpdateTime = row.LastProviderTime.UnixMilli()
	}
	return item
}

// resolveIncidentDevice 在分组系统的主机表里查找主机。四个标识逐个单独查询，
// 避免 devicedao.Find 的 OR 条件在 IP 重复时压过更精确的 UUID / 主机名。
func resolveIncidentDevice(accountType string, values incidentDeviceValues) *devicemodel.Device {
	for _, candidate := range []incidentDeviceValues{
		{uuid: values.uuid},
		{instanceID: values.instanceID},
		{instanceName: values.instanceName},
		{privateIP: values.privateIP},
	} {
		if candidate == (incidentDeviceValues{}) {
			continue
		}
		if device, err := devicedao.Find(accountType, candidate.uuid, candidate.instanceID, candidate.instanceName, candidate.privateIP); err == nil && device != nil {
			return device
		}
	}
	return nil
}

// incidentRoutes 返回事件按部门拆分后的结果。不是 Cloud SIEM 事件、无法解析
// 载荷或者没有可拆分的主机时返回 nil，调用方继续使用原有的单条发送。
func (s *Service) incidentRoutes(row *alertmodel.SecurityAlert) []incidentRoute {
	if row == nil || row.AlertType != "custom_incident" || strings.TrimSpace(row.LastPayload) == "" {
		return nil
	}
	payload := make(map[string]any)
	if err := jsonutil.Unmarshal([]byte(row.LastPayload), &payload); err != nil {
		logger.Warnf("decode cloud siem payload before routing failed: alert_id=%d error=%v", row.ID, err)
		return nil
	}
	return buildIncidentRoutes(row.ProductType, payload, resolveIncidentDevice)
}

// notifyIncidentRoutes 向每个部门群各发一条只含本部门主机内容的消息。
// 某个群失败不会影响其他群，所有失败合并后一起返回。
func (s *Service) notifyIncidentRoutes(row *alertmodel.SecurityAlert, routes []incidentRoute, by, note string, confirmedAt *time.Time) error {
	failures := make([]string, 0)
	for _, route := range routes {
		deviceID := uint(0)
		if route.device != nil {
			deviceID = route.device.ID
		}
		routeRow := s.incidentRouteRow(row, route)
		message := s.alertGroupMessage(routeRow, route.device, by, note, confirmedAt)
		robotID, dutyUser, err := resolveNotifyTarget(row.ID, deviceID, route.departmentID)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s：%s", routeLabel(route), err.Error()))
			continue
		}
		logger.Infof("routing split incident notification: alert_id=%d device_id=%d department_id=%d routes=%d im_id=%d", row.ID, deviceID, route.departmentID, len(routes), robotID)
		if err := s.notifier.Notify(context.Background(), robotID, appendDutyMention(message, dutyUser)); err != nil {
			logger.Warnf("send split incident notification failed: alert_id=%d department_id=%d error=%v", row.ID, route.departmentID, err)
			failures = append(failures, fmt.Sprintf("%s：发送告警群消息失败：%v", routeLabel(route), err))
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("事件涉及 %d 个告警群，%d 个未发送成功：%s", len(routes), len(failures), strings.Join(failures, "；"))
	}
	return nil
}

func routeLabel(route incidentRoute) string {
	if route.departmentID == 0 {
		return "未分组默认群"
	}
	if name := departmentName(route.device); name != "" {
		return name
	}
	return fmt.Sprintf("部门 %d", route.departmentID)
}

// incidentRouteRow 基于原告警复制一份，把载荷和消息换成该部门的那一部分。
func (s *Service) incidentRouteRow(row *alertmodel.SecurityAlert, route incidentRoute) *alertmodel.SecurityAlert {
	routed := *row
	routed.LastPayload = marshal(route.payload)
	item := incidentFromRow(row, route.payload)
	routed.LastMessage = s.maskMessage(buildIncidentAlertMessage(item, route.payload, route.device))
	return &routed
}

// buildIncidentRoutes 把事件载荷按主机所属部门拆成多个 incidentRoute。
// 纯函数：数据库查询由 resolve 注入，便于单元测试。
func buildIncidentRoutes(accountType string, payload map[string]any, resolve incidentHostResolver) []incidentRoute {
	segments, shared := splitIncidentPayload(accountType, payload, resolve)
	if len(segments) == 0 {
		return nil
	}

	type group struct {
		route  incidentRoute
		alerts []map[string]any
		assets []map[string]any
	}
	order := make([]uint, 0, len(segments))
	groups := make(map[uint]*group, len(segments))
	for _, segment := range segments {
		key := segment.device.DepartmentID
		g := groups[key]
		if g == nil {
			g = &group{route: incidentRoute{departmentID: key, device: segment.device}}
			groups[key] = g
			order = append(order, key)
		}
		g.alerts = append(g.alerts, segment.alerts...)
		g.assets = append(g.assets, segment.assets...)
	}
	if len(groups) < 2 {
		return nil
	}

	routes := make([]incidentRoute, 0, len(order))
	for _, key := range order {
		g := groups[key]
		alerts := append(append([]map[string]any{}, g.alerts...), shared.alerts...)
		assets := append(append([]map[string]any{}, g.assets...), shared.assets...)
		routed := make(map[string]any, len(payload))
		mergeMap(routed, payload)
		routed["AlertDetails"] = alerts
		routed["Assets"] = assets
		g.route.payload = routed
		routes = append(routes, g.route)
	}
	return routes
}

// splitIncidentPayload 按主机拆分事件载荷。返回按首次出现顺序排列的主机片段，
// 以及无法归属到任何主机的共享内容。
func splitIncidentPayload(accountType string, payload map[string]any, resolve incidentHostResolver) ([]incidentSegment, incidentSegment) {
	cache := make(map[incidentDeviceValues]*devicemodel.Device)
	lookup := func(values incidentDeviceValues) *devicemodel.Device {
		if values == (incidentDeviceValues{}) {
			return nil
		}
		if device, ok := cache[values]; ok {
			return device
		}
		device := resolve(accountType, values)
		cache[values] = device
		return device
	}

	var (
		order    []uint
		segments = make(map[uint]*incidentSegment)
		shared   incidentSegment
	)
	segmentFor := func(device *devicemodel.Device) *incidentSegment {
		segment := segments[device.ID]
		if segment == nil {
			segment = &incidentSegment{device: device}
			segments[device.ID] = segment
			order = append(order, device.ID)
		}
		return segment
	}

	// 资产是上游给出的直接主机关联，先建立 AlertUuid → 主机 的映射。
	alertDevices := make(map[string][]*devicemodel.Device)
	for _, asset := range mapSlice(payload["Assets"]) {
		device := lookup(incidentAssetDeviceValues(asset))
		if device == nil {
			shared.assets = append(shared.assets, asset)
			continue
		}
		segment := segmentFor(device)
		segment.assets = append(segment.assets, asset)
		if alertUUID := incidentAlertUUID(asset); alertUUID != "" {
			alertDevices[alertUUID] = appendDevice(alertDevices[alertUUID], device)
		}
	}

	for _, alert := range mapSlice(payload["AlertDetails"]) {
		content := incidentAlertContent(alert)
		devices := alertDevices[incidentAlertUUID(content)]
		if len(devices) == 0 {
			if device := lookup(incidentContentDeviceValues(content)); device != nil {
				devices = []*devicemodel.Device{device}
			}
		}
		if len(devices) == 0 {
			shared.alerts = append(shared.alerts, alert)
			continue
		}
		for _, device := range devices {
			segment := segmentFor(device)
			segment.alerts = append(segment.alerts, withIncidentHost(alert, content, device))
		}
	}

	result := make([]incidentSegment, 0, len(order))
	for _, id := range order {
		result = append(result, *segments[id])
	}
	return result, shared
}

func appendDevice(devices []*devicemodel.Device, device *devicemodel.Device) []*devicemodel.Device {
	for _, existing := range devices {
		if existing.ID == device.ID {
			return devices
		}
	}
	return append(devices, device)
}

func incidentAlertUUID(value map[string]any) string {
	return usefulIncidentValue(findValue(value, "AlertUuid", "alert_uuid", "AlertUUID"))
}

// incidentContentDeviceValues 提取告警明细自身携带的主机标识。这里刻意不使用
// src_ip：它通常是攻击来源，而不是受影响的主机。
func incidentContentDeviceValues(content map[string]any) incidentDeviceValues {
	return incidentDeviceValues{
		uuid:         findValue(content, "uuid", "Uuid", "UUID", "aliyun_uuid", "AliyunUUID", "host_uuid"),
		instanceID:   findValue(content, "instanceId", "InstanceId", "instance_id", "InstanceID"),
		instanceName: incidentAssetName(content),
		privateIP:    incidentAffectedIP(content),
	}
}

func incidentAffectedIP(content map[string]any) string {
	if ip := incidentDisplayValue(content, "IntranetIp", "PrivateIP", "private_ip", "host_ip", "dest_ip", "ip"); ip != "" {
		return ip
	}
	for _, key := range []string{"AssetName", "asset_name", "entity_name"} {
		if ip := incidentDisplayValue(content, key); net.ParseIP(ip) != nil {
			return ip
		}
	}
	return ""
}

// withIncidentHost 在告警明细自己没有主机名/IP 时，把已归属主机的信息写进副本，
// 这样每条命令前都能看到它所在的主机。原始明细不会被修改。
func withIncidentHost(alert, content map[string]any, device *devicemodel.Device) map[string]any {
	needName := incidentAssetName(content) == "" && usefulIncidentValue(device.InstanceName) != ""
	needIP := incidentHostIP(content) == "" && usefulIncidentValue(device.PrivateIP) != ""
	if !needName && !needIP {
		return alert
	}
	clone := make(map[string]any, len(alert)+2)
	mergeMap(clone, alert)
	if needName {
		clone["InstanceName"] = device.InstanceName
	}
	if needIP {
		clone["IntranetIp"] = device.PrivateIP
	}
	return clone
}
