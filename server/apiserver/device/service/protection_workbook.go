package service

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"xops-aegis-guard/pkg/aliyun"

	"github.com/xuri/excelize/v2"
)

const (
	detailSheet = "全部主机"
	queueSheet  = "异常主机"
)

func makeProtectionWorkbook(ctx context.Context, accounts []aliyun.AccountInventory, departments map[reportDepartmentKey]string) (ProtectionReport, error) {
	book := excelize.NewFile()
	defer book.Close()
	if err := book.SetSheetName("Sheet1", detailSheet); err != nil {
		return ProtectionReport{}, err
	}
	if _, err := book.NewSheet(queueSheet); err != nil {
		return ProtectionReport{}, err
	}
	book.SetActiveSheet(0)
	headerStyle, err := book.NewStyle(&excelize.Style{
		Font: &excelize.Font{Bold: true, Color: "FFFFFF"},
		Fill: excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"28635F"}},
	})
	if err != nil {
		return ProtectionReport{}, err
	}

	bodyStyle, err := book.NewStyle(&excelize.Style{Alignment: &excelize.Alignment{
		Vertical: "top", WrapText: true,
	}})
	if err != nil {
		return ProtectionReport{}, err
	}

	hostHeader := []any{
		"账号", "部门", "主机名/IP", "主机状态", "防护项", "排查结论",
		"缺口与复核依据", "实例 ID", "UUID", "地域", "数据来源及请求 ID",
	}

	var followup [][]any
	report := ProtectionReport{}
	if err := writeAuditRow(book, detailSheet, 1, hostHeader); err != nil {
		return report, err
	}
	detailRow := 1
	for _, account := range accounts {
		for _, asset := range account.Assets {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			client, _ := clientState(asset, runStatus(asset.Status))
			if client != clientOnline {
				continue
			}
			host := auditAsset(account, asset)
			row := host.exportRow(departments[reportDepartmentKey{account.Type, asset.UUID}])
			detailRow++
			if err := writeAuditHostRow(book, detailSheet, detailRow, row); err != nil {
				return report, err
			}
			report.Hosts++
			if len(host.pending) > 0 {
				followup = append(followup, row)
			}
			for _, check := range host.checks {
				report.Partial = report.Partial || check.status == protectionUnknown
			}
		}
		for _, item := range auditProtections {
			if account.Defenses[item.key].Issue != "" {
				report.Partial = true
			}
		}
	}
	if err := writeAuditRow(book, queueSheet, 1, hostHeader); err != nil {
		return report, err
	}
	queueRow := 1
	for _, row := range followup {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		queueRow++
		if err := writeAuditHostRow(book, queueSheet, queueRow, row); err != nil {
			return report, err
		}
	}
	for _, table := range []struct {
		sheet string
		width int
		last  int
	}{{detailSheet, len(hostHeader), detailRow}, {queueSheet, len(hostHeader), queueRow}} {
		if err := formatAuditSheet(book, table.sheet, table.width, table.last, headerStyle, bodyStyle); err != nil {
			return report, err
		}
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	buffer, err := book.WriteToBuffer()
	if err != nil {
		return report, err
	}
	report.Workbook = buffer.Bytes()
	return report, ctx.Err()
}

func writeAuditRow(book *excelize.File, sheet string, rowNumber int, values []any) error {
	// A string passed to SetSheetRow is stored as text, including values
	// beginning with an equals sign and identifiers with leading zeros.
	return book.SetSheetRow(sheet, "A"+strconv.Itoa(rowNumber), &values)
}

func writeAuditHostRow(book *excelize.File, sheet string, rowNumber int, values []any) error {
	if err := writeAuditRow(book, sheet, rowNumber, values); err != nil {
		return err
	}
	// Protection items, review reasons and source IDs use separate lines within a cell.
	lines := max(strings.Count(values[4].(string), "\n"), strings.Count(values[6].(string), "\n")*2, strings.Count(values[10].(string), "\n")*2)
	return book.SetRowHeight(sheet, rowNumber, float64(16*(lines+1)))
}

func formatAuditSheet(book *excelize.File, sheet string, width, rowCount, headerStyle, bodyStyle int) error {
	lastColumn, err := excelize.ColumnNumberToName(width)
	if err != nil {
		return err
	}
	if err := book.SetCellStyle(sheet, "A1", lastColumn+"1", headerStyle); err != nil {
		return err
	}
	if rowCount > 1 {
		if err := book.SetCellStyle(sheet, "A2", lastColumn+strconv.Itoa(rowCount), bodyStyle); err != nil {
			return err
		}
	}
	for i, width := range []float64{20, 18, 32, 14, 36, 28, 65, 25, 37, 20, 58} {
		column, err := excelize.ColumnNumberToName(i + 1)
		if err != nil {
			return err
		}
		if err := book.SetColWidth(sheet, column, column, width); err != nil {
			return err
		}
	}
	if err := book.SetPanes(sheet, &excelize.Panes{Freeze: true, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft"}); err != nil {
		return err
	}
	return book.AutoFilter(sheet, "A1:"+lastColumn+strconv.Itoa(rowCount), nil)
}

func (host auditHost) exportRow(department string) []any {
	asset := host.asset
	if department == "" {
		department = protectionUnknown
	}
	var location []string
	for _, value := range []string{asset.Name, asset.PrivateIP} {
		if value != "" {
			location = append(location, value)
		}
	}
	var items, sources []string
	reasons := slices.Clone(host.pending)
	if asset.RequestID != "" {
		sources = append(sources, "资产："+asset.RequestID)
	}
	for i, check := range host.checks {
		label := auditProtections[i].name
		status := label + "：" + check.status
		items = append(items, status)
		if check.requestID != "" {
			sources = append(sources, label+"："+check.requestID)
		}
	}
	return []any{
		host.account, department, strings.Join(location, "\n"), host.run, strings.Join(items, "\n"), host.conclusion,
		strings.Join(reasons, "\n"), asset.InstanceID, asset.UUID, asset.Region, strings.Join(sources, "\n"),
	}
}
