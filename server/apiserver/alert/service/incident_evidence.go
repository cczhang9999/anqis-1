package service

import "strings"

const (
	maxEvidenceLines = 15
	maxEvidenceRunes = 300
)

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
		if runes := []rune(value); len(runes) > maxEvidenceRunes {
			value = string(runes[:maxEvidenceRunes]) + "…"
		}
		if seen[value] {
			return
		}
		seen[value] = true
		lines = append(lines, label+"："+value)
	}

	add("文件路径", findValue(content, "file_path", "filepath", "trojan_path", "trojanpath", "suspicious.wbd.wb.trojanpath", "webshell_path"))
	add("MD5", findValue(content, "file_md5", "md5"))
	add("SHA256", findValue(content, "file_sha256", "sha256"))
	add("恶意类型", findValue(content, "malware_type", "virus_name", "malware_name"))

	for _, info := range mapSlice(content["AlertInfoList"]) {
		label := usefulIncidentValue(findValue(info, "KeyName"))
		if label != "" {
			add(label, messageValue(info["Values"]))
		}
	}
	return lines
}
