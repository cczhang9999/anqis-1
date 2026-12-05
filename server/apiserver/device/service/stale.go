package service

import (
	"xops-aegis-guard/pkg/aliyun"
	"xops-aegis-guard/server/apiserver/device/model"
)

// maxStaleDeviceRatio 是一次同步最多允许清理的设备占比。安骑士接口偶发返回
// 不完整的数据时，超过这个比例就拒绝清理，避免把大批设备误删。
const maxStaleDeviceRatio = 0.5

type deviceIPKey struct {
	accountType string
	privateIP   string
}

// selectDevicesForSync 合并同账号类型、同内网 IP 的本次拉取结果。
// 优先保留 UUID 对应的既有记录中更新时间最新的一台；没有匹配记录时保留首条。
// 空 IP 不足以确认设备身份，因此逐条保留。
func selectDevicesForSync(pulled []aliyun.Device, existing []model.Device) []aliyun.Device {
	existingByIP := make(map[deviceIPKey][]model.Device)
	for _, device := range existing {
		if device.Provider != "aliyun" || device.PrivateIP == "" {
			continue
		}
		key := deviceIPKey{accountType: device.AccountType, privateIP: device.PrivateIP}
		existingByIP[key] = append(existingByIP[key], device)
	}

	groups := make(map[deviceIPKey][]aliyun.Device)
	order := make([]deviceIPKey, 0)
	result := make([]aliyun.Device, 0, len(pulled))
	for _, device := range pulled {
		if device.PrivateIP == "" {
			result = append(result, device)
			continue
		}
		key := deviceIPKey{accountType: device.AccountType, privateIP: device.PrivateIP}
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], device)
	}

	for _, key := range order {
		candidates := groups[key]
		if len(candidates) == 1 {
			result = append(result, candidates[0])
			continue
		}

		candidateUUIDs := make(map[string]struct{}, len(candidates))
		for _, candidate := range candidates {
			candidateUUIDs[candidate.UUID] = struct{}{}
		}
		var newest *model.Device
		for i := range existingByIP[key] {
			device := &existingByIP[key][i]
			if _, ok := candidateUUIDs[device.AliyunUUID]; !ok {
				continue
			}
			if newest == nil || newerDevice(*device, *newest) {
				newest = device
			}
		}
		if newest != nil {
			for _, candidate := range candidates {
				if candidate.UUID == newest.AliyunUUID {
					result = append(result, candidate)
					break
				}
			}
		} else {
			result = append(result, candidates[0])
		}
	}
	return result
}

func newerDevice(left, right model.Device) bool {
	if left.UpdatedAt != nil && right.UpdatedAt != nil && !left.UpdatedAt.Equal(*right.UpdatedAt) {
		return left.UpdatedAt.After(*right.UpdatedAt)
	}
	if left.UpdatedAt != nil && right.UpdatedAt == nil {
		return true
	}
	if left.UpdatedAt == nil && right.UpdatedAt != nil {
		return false
	}
	return left.ID > right.ID
}

// staleDevice 是一台已不在安骑士里的设备，以及接替它的设备。
type staleDevice struct {
	device model.Device
	// replacementID 是内网 IP 相同的在线设备（主机改名/重建后的新记录），
	// 为 0 表示没有接替者。
	replacementID uint
}

// planStaleDevices 对比分组系统里已有的设备和本次从安骑士拉到的设备 UUID。
// 安骑士是设备的唯一来源：不在本次结果里的设备视为已被替换或下线。
// 内网 IP 恰好对应一台在线设备时，认为它是旧设备的接替者。
func planStaleDevices(existing []model.Device, liveUUIDs map[string]struct{}) []staleDevice {
	live := make([]model.Device, 0, len(existing))
	stale := make([]model.Device, 0)
	for _, device := range existing {
		if _, ok := liveUUIDs[device.AliyunUUID]; ok {
			live = append(live, device)
		} else {
			stale = append(stale, device)
		}
	}
	liveByIP := make(map[string][]uint, len(live))
	for _, device := range live {
		if device.PrivateIP != "" {
			liveByIP[device.PrivateIP] = append(liveByIP[device.PrivateIP], device.ID)
		}
	}
	result := make([]staleDevice, 0, len(stale))
	for _, device := range stale {
		item := staleDevice{device: device}
		if ids := liveByIP[device.PrivateIP]; device.PrivateIP != "" && len(ids) == 1 {
			item.replacementID = ids[0]
		}
		result = append(result, item)
	}
	return result
}

// staleWithinLimit 判断本次清理的数量是否在安全范围内。
func staleWithinLimit(stale, total int) bool {
	return total == 0 || float64(stale) <= float64(total)*maxStaleDeviceRatio
}

// staleRemovalWithinLimit 只对没有 IP 接替设备的记录应用比例保护。
// 同 IP 重复记录已有明确保留设备，必须完成合并，即使它们超过通用清理比例。
func staleRemovalWithinLimit(stale []staleDevice, total int) bool {
	unmatched := 0
	for _, item := range stale {
		if item.replacementID == 0 {
			unmatched++
		}
	}
	return staleWithinLimit(unmatched, total)
}
