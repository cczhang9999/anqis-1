package service

import (
	"net"
	"strings"

	"xops-aegis-guard/logger"
	devicedao "xops-aegis-guard/server/apiserver/device/dao"
	devicemodel "xops-aegis-guard/server/apiserver/device/model"
	grouprules "xops-aegis-guard/server/apiserver/grouprule/service"
)

type incidentDeviceValues struct {
	uuid         string
	instanceID   string
	instanceName string
	privateIP    string
}

// hostIdentity reads host fields from one asset or detail. Connection endpoints
// (src_ip, dst_ip and dest_ip) do not establish the identity of the host.
func hostIdentity(payload map[string]any) incidentDeviceValues {
	fields := make(map[string]any)
	for _, info := range mapSlice(payload["AssetInfo"]) {
		key := normalizeHostField(messageValue(info["Key"]))
		if fields[key] == nil {
			fields[key] = info["Values"]
		}
	}
	for key, value := range payload {
		key = normalizeHostField(key)
		if usefulIncidentValue(messageValue(value)) != "" {
			fields[key] = value
		}
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if value := usefulIncidentValue(messageValue(fields[key])); value != "" {
				return value
			}
		}
		return ""
	}
	keys := incidentDeviceValues{
		uuid:       get("aliyunuuid", "hostuuid", "uuid", "assetuuid"),
		instanceID: get("instanceid"),
	}
	for _, field := range []string{"intranetip", "privateip", "hostip", "innerip", "ip"} {
		if ip := get(field); net.ParseIP(ip) != nil {
			keys.privateIP = ip
			break
		}
	}
	for _, field := range []string{"instancename", "hostname", "assetname", "entityname"} {
		name := get(field)
		if name == "" {
			continue
		}
		if net.ParseIP(name) != nil {
			if keys.privateIP == "" {
				keys.privateIP = name
			}
		} else if keys.instanceName == "" {
			keys.instanceName = name
		}
	}
	return keys
}

func normalizeHostField(value string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.TrimSpace(value)))
}

func resolveIncidentDevice(accountType string, keys incidentDeviceValues) *devicemodel.Device {
	device, err := devicedao.Find(accountType, keys.uuid, keys.instanceID, keys.instanceName, keys.privateIP)
	if err != nil && !devicedao.IsNotFound(err) {
		logger.Errorf("resolve alert host failed: account=%s error=%v", accountType, err)
	}
	return device
}

type alertDestination struct {
	departmentID uint
	device       *devicemodel.Device
	reason       string
}

func destinationForHost(keys incidentDeviceValues, device *devicemodel.Device) alertDestination {
	if device != nil {
		if device.DepartmentID == 0 {
			return alertDestination{device: device, reason: "关联主机尚未分部门"}
		}
		return alertDestination{departmentID: device.DepartmentID, device: device}
	}
	if keys.instanceName != "" || keys.privateIP != "" {
		rule, err := grouprules.MatchHost(keys.instanceName, keys.privateIP)
		if err != nil {
			logger.Errorf("match rule for unassociated alert failed: %v", err)
		}
		if rule != nil {
			name := departmentName(&devicemodel.Device{DepartmentID: rule.DepartmentID})
			if name == "" {
				name = routeLabel(rule.DepartmentID)
			}
			return alertDestination{
				departmentID: rule.DepartmentID,
				reason:       "未关联到主机，按分组规则 " + rule.Name + " 发到 " + name + " 部门",
			}
		}
	}
	return alertDestination{reason: "未关联主机"}
}
