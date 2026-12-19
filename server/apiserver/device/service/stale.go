package service

import "xops-aegis-guard/server/apiserver/device/model"

// maxStaleDeviceRatio 限制单轮清理比例，避免上游返回不完整数据时误删。
const maxStaleDeviceRatio = 0.5

func planStaleDevices(existing []model.Device, liveUUIDs map[string]struct{}) []model.Device {
	var stale []model.Device
	for _, device := range existing {
		if _, ok := liveUUIDs[device.AliyunUUID]; !ok {
			stale = append(stale, device)
		}
	}
	return stale
}

func staleWithinLimit(stale, total int) bool {
	return total == 0 || float64(stale) <= float64(total)*maxStaleDeviceRatio
}
