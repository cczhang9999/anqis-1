package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"xops-aegis-guard/logger"
	"xops-aegis-guard/pkg/aliyun"
	"xops-aegis-guard/pkg/redisstore"
	"xops-aegis-guard/server/apiserver/device/dao"
)

const (
	protectionEffective = "已生效"
	protectionUnknown   = "待核实"
	clientOnline        = "在线"
	running             = "运行中"
	poweredOff          = "已关机"
	conclusionPassed    = "防护项均已生效"
)

var auditProtections = []struct{ key, name string }{
	{"auto_breaking", "防病毒"},
	{"alinet", "恶意网络行为防御"},
	{"ransomware_breaking", "防勒索（诱饵捕获）"},
	{"webshell_cloud_breaking", "网站后门连接防御"},
	{"alisecguard", "客户端自保护"},
}

type ProtectionReport struct {
	Workbook []byte
	Partial  bool
	Hosts    int
}

type auditHost struct {
	asset      aliyun.InventoryAsset
	account    string
	run        string
	client     string
	checks     []protectionCheck
	pending    []string
	conclusion string
}

type reportDepartmentKey struct{ accountType, uuid string }

type protectionCheck struct {
	status    string
	reason    string
	requestID string
}

func ExportProtectionReport(ctx context.Context, traceID string) (ProtectionReport, error) {
	if syncInstance == nil || syncInstance.clients == nil {
		return ProtectionReport{}, errors.New("设备采集服务未初始化")
	}
	var report ProtectionReport
	err := redisstore.New().WithRenewingLock(ctx, "device-protection-report", 2*time.Minute, func(ctx context.Context) error {
		kinds := make([]string, 0, len(auditProtections))
		for _, item := range auditProtections {
			kinds = append(kinds, item.key)
		}
		accounts, err := syncInstance.clients.PullProtectionInventory(ctx, traceID, kinds)
		if err != nil {
			return err
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		rows, lookupErr := dao.ProtectionReportDepartments(lookupCtx)
		cancel()
		if lookupErr != nil {
			logger.Warnf("protection report trace=%s department lookup failed: %v", traceID, lookupErr)
			rows = nil
		}
		departments := matchReportDepartments(accounts, rows)
		report, err = makeProtectionWorkbook(ctx, accounts, departments)
		return err
	})
	if err != nil {
		return ProtectionReport{}, err
	}
	return report, nil
}

func matchReportDepartments(accounts []aliyun.AccountInventory, rows []dao.ProtectionReportDepartment) map[reportDepartmentKey]string {
	seen := make(map[reportDepartmentKey]int)
	for _, account := range accounts {
		for _, asset := range account.Assets {
			if asset.UUID != "" {
				seen[reportDepartmentKey{account.Type, asset.UUID}]++
			}
		}
	}
	result := make(map[reportDepartmentKey]string)
	for _, row := range rows {
		key := reportDepartmentKey{strings.ToUpper(strings.TrimSpace(row.AccountType)), strings.TrimSpace(row.AliyunUUID)}
		if seen[key] == 1 {
			if row.DepartmentID == 0 {
				result[key] = "未分配"
			} else if name := strings.TrimSpace(row.DepartmentName); name != "" {
				result[key] = name
			}
		}
	}
	return result
}

func auditAsset(account aliyun.AccountInventory, asset aliyun.InventoryAsset) auditHost {
	host := auditHost{
		asset: asset, account: account.Name, run: runStatus(asset.Status),
	}
	if host.run == "未知" {
		host.pending = append(host.pending, "实例运行状态未知")
	}
	if asset.UUID == "" {
		host.pending = append(host.pending, "资产缺少 UUID")
	}
	client, clientIssue := clientState(asset, host.run)
	host.client = client
	if host.client == protectionUnknown {
		host.pending = append(host.pending, clientIssue)
	}

	for _, item := range auditProtections {
		check := checkProtection(account.Defenses[item.key], asset, host.client)
		host.checks = append(host.checks, check)
		if check.status == protectionUnknown {
			host.pending = append(host.pending, item.name+"："+check.reason)
		}
	}
	switch {
	case len(host.pending) > 0:
		host.conclusion = protectionUnknown
	case host.run == poweredOff:
		host.conclusion = "已关机"
	default:
		host.conclusion = conclusionPassed
	}
	return host
}

func runStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "running":
		return running
	case "notrunning":
		return poweredOff
	default:
		return "未知"
	}
}

func clientState(asset aliyun.InventoryAsset, run string) (state, reason string) {
	main := strings.ToLower(strings.TrimSpace(asset.ClientStatus))
	sub := strings.ToLower(strings.TrimSpace(asset.ClientSubStatus))
	if sub != "" {
		expected := sub
		if sub == "stopped" || sub == "uninstalled" {
			expected = "offline"
		}
		if (main != "" && main != expected) || (sub == "stopped" && run == running) ||
			(sub == "online" && run == poweredOff) {
			return protectionUnknown, "客户端主状态、子状态或实例运行状态冲突"
		}
		main = sub
	}
	switch main {
	case "online":
		if run == poweredOff {
			return protectionUnknown, "已关机实例的客户端状态为在线"
		}
		return clientOnline, ""
	case "offline":
		return "离线", "客户端离线"
	case "pause":
		return "暂停保护", "客户端暂停保护"
	case "uninstalled":
		return "未安装", "客户端未安装"
	case "stopped":
		return "服务器关机", ""
	default:
		return protectionUnknown, "客户端状态缺失或无法识别"
	}
}

func checkProtection(evidence aliyun.DefenseEvidence, asset aliyun.InventoryAsset, client string) protectionCheck {
	check := protectionCheck{status: protectionUnknown, requestID: evidence.RequestID}
	switch {
	case asset.UUID == "":
		check.reason = "资产缺少 UUID"
	case evidence.Issue != "":
		check.reason = evidence.Issue
	case evidence.Enabled == nil:
		check.reason = "缺少可核对的云端生效名单"
	case client != clientOnline:
		check.reason = "客户端状态待核实"
	default:
		if _, listed := evidence.Enabled[asset.UUID]; listed {
			check.status = protectionEffective
			check.reason = "UUID 位于云端生效名单，客户端在线"
		} else {
			check.reason = "UUID 未在生效名单，查询覆盖范围待核实"
		}
	}
	return check
}
