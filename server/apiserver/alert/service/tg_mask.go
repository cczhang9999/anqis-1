package service

import (
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// TG 群属于外部渠道，推送前对消息再做一层脱敏：IP、实例名、账号、路径、系统信息。
// 原部门群的消息不经过这里，内容保持不变。

// tgKnownValues 是消息所属主机的已知标识，会在全文范围内被替换。
type tgKnownValues struct {
	InstanceName string
	PrivateIP    string
	InstanceID   string
	UUID         string
	OSName       string
}

var (
	reTGURL       = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s"'<>)\]]+`)
	reTGUserHost  = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_.-]{0,31}@[A-Za-z0-9][A-Za-z0-9.-]*`)
	reTGIPv4      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reTGIPv6      = regexp.MustCompile(`(?i)\b[0-9a-f:]*::[0-9a-f:]*[0-9a-f]\b|\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b`)
	reTGUnixPath  = regexp.MustCompile(`(^|[\s"'=(\[,;，：:>])((?:~|)(?:/[^\s/"'|;,()<>\[\]：:，]+){2,}/?|~(?:/[^\s/"'|;,()<>\[\]：:，]+)+/?)`)
	reTGWinPath   = regexp.MustCompile(`\b[A-Za-z]:\\(?:[^\\\s"'|<>:*?]+\\)*[^\\\s"'|<>:*?]*`)
	reTGInstID    = regexp.MustCompile(`\bi-[0-9a-z]{8,}\b`)
	reTGUUID      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	tgInstanceKey = map[string]bool{"实例名称": true, "实例名": true, "资产名称": true, "资产": true, "告警主机": true, "主机名": true, "主机名称": true, "主机": true, "hostname": true, "host": true, "instancename": true, "assetname": true, "k8s节点名称": true, "节点名称": true}
	tgAccountKey  = map[string]bool{"用户名": true, "用户": true, "账号": true, "登录账号": true, "文件创建用户": true, "操作用户": true, "操作账号": true, "执行用户": true, "进程用户": true, "username": true, "user": true, "account": true, "loginuser": true}
	tgSystemKey   = map[string]bool{"操作系统": true, "系统": true, "系统版本": true, "系统信息": true, "内核": true, "内核版本": true, "发行版": true, "平台": true, "kernel": true, "os": true, "osname": true, "osversion": true}
)

// tgMaskMessage 返回脱敏后的消息。
func tgMaskMessage(message string, known tgKnownValues) string {
	lines := strings.Split(message, "\n")
	for i, line := range lines {
		lines[i] = tgMaskLabeledLine(line)
	}
	text := strings.Join(lines, "\n")

	// 主机已知标识：全文替换，覆盖命令行等自由文本里出现的情况。
	text = tgReplaceKnown(text, known.InstanceName, tgMaskName(known.InstanceName))
	text = tgReplaceKnown(text, known.PrivateIP, tgMaskIPv4(known.PrivateIP))
	text = tgReplaceKnown(text, known.InstanceID, "i-****")
	text = tgReplaceKnown(text, known.UUID, "****")
	text = tgReplaceKnown(text, known.OSName, "***")

	text = reTGURL.ReplaceAllStringFunc(text, func(m string) string {
		scheme := m[:strings.Index(m, "://")+3]
		return scheme + "***"
	})
	text = reTGUserHost.ReplaceAllString(text, "***@***")
	text = reTGIPv4.ReplaceAllStringFunc(text, tgMaskIPv4)
	text = reTGIPv6.ReplaceAllStringFunc(text, func(m string) string {
		if net.ParseIP(m) == nil {
			return m
		}
		head := m
		if idx := strings.Index(m, ":"); idx > 0 {
			head = m[:idx]
		}
		return head + ":****"
	})
	text = reTGWinPath.ReplaceAllStringFunc(text, func(m string) string {
		parts := strings.Split(m, `\`)
		return parts[0] + `\***\` + parts[len(parts)-1]
	})
	text = reTGUnixPath.ReplaceAllStringFunc(text, func(m string) string {
		sub := reTGUnixPath.FindStringSubmatch(m)
		prefix, path := sub[1], sub[2]
		trimmed := strings.TrimRight(path, "/")
		base := trimmed[strings.LastIndex(trimmed, "/")+1:]
		root := "/"
		if strings.HasPrefix(path, "~") {
			root = "~/"
		}
		out := prefix + root + "***/" + base
		if strings.HasSuffix(path, "/") {
			out += "/"
		}
		return out
	})
	text = reTGInstID.ReplaceAllString(text, "i-****")
	text = reTGUUID.ReplaceAllStringFunc(text, func(m string) string { return m[:4] + "****" })
	return text
}

// tgMaskLabeledLine 处理「标签：值」形式的行，按标签含义整体脱敏值。
func tgMaskLabeledLine(line string) string {
	idx := -1
	sepLen := 0
	for i, r := range line {
		if r == '：' {
			idx, sepLen = i, len("：")
			break
		}
		if r == ':' {
			idx, sepLen = i, 1
			break
		}
	}
	if idx <= 0 {
		return line
	}
	label := tgNormalizeLabel(line[:idx])
	value := line[idx+sepLen:]
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return line
	}
	lead := value[:len(value)-len(strings.TrimLeft(value, " \t"))]
	switch {
	case tgInstanceKey[label]:
		return line[:idx+sepLen] + lead + tgMaskName(trimmed)
	case tgAccountKey[label]:
		return line[:idx+sepLen] + lead + tgMaskAccount(trimmed)
	case tgSystemKey[label]:
		return line[:idx+sepLen] + lead + "***"
	}
	return line
}

func tgNormalizeLabel(label string) string {
	var b strings.Builder
	for _, r := range label {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

func tgReplaceKnown(text, value, replacement string) string {
	value = strings.TrimSpace(value)
	if len([]rune(value)) < 4 {
		return text
	}
	return strings.ReplaceAll(text, value, replacement)
}

// tgMaskName 保留首尾各 2 位（过短则只保留首位），用于实例名。
func tgMaskName(value string) string {
	r := []rune(strings.TrimSpace(value))
	switch {
	case len(r) == 0:
		return ""
	case len(r) <= 2:
		return "***"
	case len(r) <= 5:
		return string(r[:1]) + "***"
	}
	return string(r[:2]) + "***" + string(r[len(r)-2:])
}

// tgMaskAccount 只保留账号首位。
func tgMaskAccount(value string) string {
	r := []rune(strings.TrimSpace(value))
	if len(r) == 0 {
		return ""
	}
	if len(r) == 1 {
		return "***"
	}
	return string(r[:1]) + "***"
}

// tgMaskIPv4 保留首尾两段：10.1.2.3 -> 10.*.*.3；非法 IP 原样返回。
func tgMaskIPv4(value string) string {
	parts := strings.Split(value, ".")
	if len(parts) != 4 {
		return value
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return value
		}
	}
	return parts[0] + ".*.*." + parts[3]
}
