package service

import (
	"fmt"
	"strings"
	"time"

	"xops-aegis-guard/pkg/aliyun"
	alertmodel "xops-aegis-guard/server/apiserver/alert/model"
	alerttools "xops-aegis-guard/server/apiserver/alert/tools"
	devicemodel "xops-aegis-guard/server/apiserver/device/model"
)

type incidentRoute struct {
	alertDestination
	payload   map[string]any
	host      incidentDeviceValues
	multiHost bool
	reasons   []string
}

func incidentLatestTime(payload map[string]any, createMillis int64) *time.Time {
	return alerttools.IncidentLatestTime(payload, parseProviderTime("", createMillis))
}

func incidentFromRow(row *alertmodel.SecurityAlert, payload map[string]any) aliyun.Incident {
	item := aliyun.Incident{
		AccountType: row.ProductType,
		ProviderID:  row.ProviderAlertID,
		Title:       row.Title,
		Level:       row.Severity,
		CreateTime:  int64Value(payload["CreateTime"]),
		Payload:     payload,
		Assets:      mapSlice(payload["Assets"]),
	}
	if item.CreateTime == 0 && row.FirstProviderTime != nil {
		item.CreateTime = row.FirstProviderTime.UnixMilli()
	}
	return item
}

func (s *Service) incidentRouteRow(row *alertmodel.SecurityAlert, route incidentRoute) *alertmodel.SecurityAlert {
	routed := *row
	item := incidentFromRow(row, route.payload)
	routed.LastProviderTime = incidentLatestTime(route.payload, item.CreateTime)
	cleaned := alertPayloadMap(s.mask(route.payload))
	routed.LastPayload = marshal(cleaned)
	routed.LastMessage = s.maskMessage(buildIncidentAlertMessage(item, cleaned, route.device))
	return &routed
}

func routeLabel(departmentID uint) string {
	if departmentID == 0 {
		return "未分组默认群"
	}
	return fmt.Sprintf("部门 %d", departmentID)
}

func incidentAlertUUID(value map[string]any) string {
	return usefulIncidentValue(findValue(value, "AlertUuid", "alert_uuid", "AlertUUID", "LogUuid"))
}

// buildIncidentRoutes keeps each asset and detail within its destination. An
// unidentified detail goes to the default group, separately from known hosts.
func buildIncidentRoutes(payload map[string]any, resolve func(incidentDeviceValues) alertDestination) []incidentRoute {
	type group struct {
		route  incidentRoute
		alerts []map[string]any
		assets []map[string]any
	}
	groups := make(map[uint]*group)
	var order []uint
	byHost := make(map[incidentDeviceValues]alertDestination)
	lookup := func(keys incidentDeviceValues) alertDestination {
		if route, ok := byHost[keys]; ok {
			return route
		}
		route := resolve(keys)
		byHost[keys] = route
		return route
	}
	add := func(target alertDestination, host incidentDeviceValues) *group {
		if target.device != nil {
			host = incidentDeviceValues{uuid: target.device.AliyunUUID, instanceName: target.device.InstanceName, privateIP: target.device.PrivateIP}
		}
		g := groups[target.departmentID]
		if g == nil {
			g = &group{route: incidentRoute{alertDestination: target, host: host}}
			groups[target.departmentID] = g
			order = append(order, target.departmentID)
		}
		if g.route.host != host {
			g.route.multiHost = true
		}
		if target.reason != "" {
			found := false
			for _, reason := range g.route.reasons {
				found = found || reason == target.reason
			}
			if !found {
				g.route.reasons = append(g.route.reasons, target.reason)
			}
		}
		return g
	}
	type assetTarget struct {
		host   incidentDeviceValues
		target alertDestination
	}
	alertAssets := make(map[string][]assetTarget)
	assets, details := mapSlice(payload["Assets"]), mapSlice(payload["AlertDetails"])
	for _, asset := range assets {
		host := hostIdentity(asset)
		target := lookup(host)
		g := add(target, host)
		g.assets = append(g.assets, asset)
		if id := incidentAlertUUID(asset); id != "" && (target.device != nil || target.departmentID != 0) {
			alertAssets[id] = append(alertAssets[id], assetTarget{host, target})
		}
	}
	for _, alert := range details {
		content := incidentAlertContent(alert)
		targets := alertAssets[incidentAlertUUID(content)]
		// Use the event-level identity only when there is no asset and the
		// provider returned a single detail without a host of its own.
		if len(targets) == 0 {
			host := hostIdentity(content)
			if host == (incidentDeviceValues{}) && len(assets) == 0 && len(details) == 1 {
				host = hostIdentity(payload)
			}
			targets = []assetTarget{{host, lookup(host)}}
		}
		seen := make(map[uint]bool)
		for _, item := range targets {
			g := add(item.target, item.host)
			if seen[item.target.departmentID] {
				continue
			}
			seen[item.target.departmentID] = true
			g.alerts = append(g.alerts, withIncidentHost(alert, content, item.target.device))
		}
	}
	if len(groups) == 0 {
		host := hostIdentity(payload)
		add(lookup(host), host)
	}

	routes := make([]incidentRoute, 0, len(order))
	for _, id := range order {
		g := groups[id]
		routed := make(map[string]any, len(payload))
		if len(groups) == 1 {
			mergeMap(routed, payload)
		} else {
			// Event descriptions may include data from every department.
			routed["CreateTime"] = payload["CreateTime"]
		}
		routed["AlertDetails"] = g.alerts
		routed["Assets"] = g.assets
		g.route.payload = routed
		routes = append(routes, g.route)
	}
	return routes
}

func withIncidentHost(alert, content map[string]any, device *devicemodel.Device) map[string]any {
	if device == nil {
		return alert
	}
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

func incidentRouteReasons(route incidentRoute) string {
	return strings.Join(route.reasons, "\n")
}
