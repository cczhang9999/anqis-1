package service

import "strings"

const (
	maxEvidenceLines = 15
	maxEvidenceRunes = 300
	// 达到该长度的值若已在前面打印过，不再重复；短值（如进程 ID）可能只是碰巧相同。
	minDedupeRunes = 8
)

// AlertInfoList 的字段含义在 KeyName 里，按字段名做的脱敏匹配不到，需要在这里处理。
var sensitiveEvidenceLabels = []string{"password", "passwd", "pwd", "secret", "token", "accesskey", "access_key", "密码", "口令", "密钥"}

func isSensitiveEvidenceLabel(label string) bool {
	label = strings.ToLower(label)
	for _, word := range sensitiveEvidenceLabels {
		if strings.Contains(label, word) {
			return true
		}
	}
	return false
}

// incidentEvidenceLines 提取告警里的具体证据（恶意文件路径、哈希等），
// 并打印云厂商在 AlertInfoList 中给出的“名称-值”明细。existing 用于去重。
func incidentEvidenceLines(content map[string]any, existing []string) []string {
	var lines []string
	seen := make(map[string]bool)
	for _, line := range existing {
		if _, value, ok := strings.Cut(line, "："); ok {
			seen[value] = true
		}
	}
	add := func(label, value string) {
		value = usefulIncidentValue(value)
		if value == "" || len(lines) >= maxEvidenceLines {
			return
		}
		key := label + "：" + value
		runes := []rune(value)
		if seen[key] || (len(runes) >= minDedupeRunes && seen[value]) {
			return
		}
		seen[key], seen[value] = true, true
		if len(runes) > maxEvidenceRunes {
			value = string(runes[:maxEvidenceRunes]) + "…"
		}
		lines = append(lines, label+"："+value)
	}

	// 逐个字段查找：findValue 遍历 map 的顺序不固定，一次传多个字段名结果会不稳定。
	for _, field := range []struct {
		label string
		keys  []string
	}{
		{"文件路径", []string{"file_path", "filepath", "trojan_path", "trojanpath", "suspicious.wbd.wb.trojanpath", "webshell_path"}},
		{"MD5", []string{"file_md5", "md5"}},
		{"SHA256", []string{"file_sha256", "sha256"}},
		{"恶意类型", []string{"malware_type", "virus_name", "malware_name"}},
	} {
		for _, key := range field.keys {
			add(field.label, findValue(content, key))
		}
	}

	for _, info := range mapSlice(content["AlertInfoList"]) {
		label := usefulIncidentValue(findValue(info, "KeyName"))
		if label != "" {
			value := messageValue(info["Values"])
			if isSensitiveEvidenceLabel(label) && usefulIncidentValue(value) != "" {
				value = "******"
			}
			add(label, value)
		}
	}
	return lines
}
