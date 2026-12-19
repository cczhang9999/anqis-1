package service

import (
	"testing"
	"time"

	alerttools "xops-aegis-guard/server/apiserver/alert/tools"
	devicemodel "xops-aegis-guard/server/apiserver/device/model"
)

func TestHostIdentityNormalizesIPLabelsWithoutUsingConnectionEndpoints(t *testing.T) {
	keys := hostIdentity(map[string]any{
		"AssetName": "10.0.0.8",
		"src_ip":    "10.0.0.1",
		"dest_ip":   "10.0.0.2",
		"AssetInfo": []map[string]any{
			{"Key": "HostName", "Values": "worker-01"},
			{"Key": "instanceId", "Values": "i-0123"},
		},
	})
	if keys != (incidentDeviceValues{instanceName: "worker-01", instanceID: "i-0123", privateIP: "10.0.0.8"}) {
		t.Fatalf("unexpected host identity: %+v", keys)
	}
	if connection := hostIdentity(map[string]any{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dest_ip": "10.0.0.3"}); connection != (incidentDeviceValues{}) {
		t.Fatalf("connection addresses were promoted to host keys: %+v", connection)
	}
}

func TestIncidentRoutesUseTheirOwnOccurrences(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.Local)
	detail := func(id, host string, age time.Duration) map[string]any {
		return map[string]any{"AlertUuid": id, "HostName": host, "OccurTime": now.Add(-age).Format(time.DateTime)}
	}
	previous := map[string]any{
		"CreateTime": now.Add(-time.Hour).UnixMilli(),
		"AlertDetails": []map[string]any{
			detail("a1", "host-a", time.Minute),
			detail("b1", "host-b", 30*time.Minute),
			detail("unknown", "", 2*time.Minute),
		},
	}
	current := map[string]any{
		"CreateTime":  previous["CreateTime"],
		"UpdateTime":  now.UnixMilli(),
		"Description": "full event text",
		"AlertDetails": append(mapSlice(previous["AlertDetails"]),
			detail("b2", "host-b", 10*time.Minute)),
	}
	resolve := func(keys incidentDeviceValues) alertDestination {
		switch keys.instanceName {
		case "host-a":
			return alertDestination{departmentID: 1, device: &devicemodel.Device{InstanceName: "host-a"}}
		case "host-b":
			return alertDestination{departmentID: 2, device: &devicemodel.Device{InstanceName: "host-b"}}
		default:
			return alertDestination{reason: "未关联主机"}
		}
	}
	oldGlobal := alerttools.IncidentLatestTime(previous, nil)
	if !oldGlobal.Equal(*alerttools.IncidentLatestTime(current, nil)) || !incidentSnapshotAdvanced(current, previous, nil) {
		t.Fatal("a department advance must be detected when the incident-wide maximum stays the same")
	}
	oldByDepartment := make(map[uint]*time.Time)
	for _, route := range buildIncidentRoutes(previous, resolve) {
		oldByDepartment[route.departmentID] = alerttools.IncidentLatestTime(route.payload, nil)
	}
	routes := buildIncidentRoutes(current, resolve)
	if len(routes) != 3 {
		t.Fatalf("got %d routes, want two departments and the default group", len(routes))
	}
	for _, route := range routes {
		latest := alerttools.IncidentLatestTime(route.payload, nil)
		send := incidentRouteIsNew(latest, oldByDepartment[route.departmentID], oldGlobal, route, incidentDetailTimes(previous), false, now)
		if send != (route.departmentID == 2) {
			t.Errorf("department %d notification = %t", route.departmentID, send)
		}
		if route.payload["Description"] != nil {
			t.Error("a split route contains the incident-wide description")
		}
	}
}

func TestIncidentTimesIgnoreUpdateTimeAndSuppressOldAlerts(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.Local)
	created := now.Add(-4 * 24 * time.Hour)
	payload := map[string]any{"CreateTime": created.UnixMilli(), "UpdateTime": now.UnixMilli()}
	latest := incidentLatestTime(payload, 0)
	if latest == nil || !latest.Equal(created) {
		t.Fatalf("details-free incident time = %v, want %v", latest, created)
	}
	if incidentRouteIsNew(latest, nil, nil, incidentRoute{}, nil, true, now) {
		t.Error("an incident whose latest alert is more than 72h old would be sent")
	}
}
