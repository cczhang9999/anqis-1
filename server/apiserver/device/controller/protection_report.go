package controller

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"xops-aegis-guard/logger"
	"xops-aegis-guard/pkg/middleware"
	"xops-aegis-guard/pkg/redisstore"
	"xops-aegis-guard/server/apiserver/device/service"

	"github.com/gin-gonic/gin"
)

const protectionWorkbookType = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

type protectionExporter func(context.Context, string) (service.ProtectionReport, error)

func downloadProtectionReport(export protectionExporter) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		ctx.Header("Cache-Control", "no-store, private")
		ctx.Header("X-Content-Type-Options", "nosniff")

		userID := middleware.TokenUserID(ctx)
		operator, exists := middleware.GetUserFromContext(ctx)
		if userID == 0 || !exists || operator == nil || operator.UserId != userID {
			ctx.JSON(http.StatusUnauthorized, gin.H{"message": "请登录后下载报表"})
			return
		}
		if operator.Is_super != 1 {
			logger.Warnf("protection report actor=%d result=forbidden", userID)
			ctx.JSON(http.StatusForbidden, gin.H{"message": "没有全量主机防护报表导出权限"})
			return
		}

		traceID, err := protectionReportID()
		if err != nil {
			logger.Errorf("protection report actor=%d result=trace_id_failed: %v", userID, err)
			ctx.JSON(http.StatusInternalServerError, gin.H{"message": "无法启动报表采集，请稍后重试"})
			return
		}
		started := time.Now()
		logger.Infof("protection report trace=%s actor=%d started=%s", traceID, userID, started.UTC().Format(time.RFC3339))
		work, cancel := context.WithTimeout(ctx.Request.Context(), 110*time.Second)
		defer cancel()

		report, err := export(work, traceID)
		if err != nil {
			status, message := http.StatusBadGateway, "报表生成失败，请使用追踪编号查看采集日志。"
			switch {
			case errors.Is(err, redisstore.ErrLockHeld):
				status, message = http.StatusTooManyRequests, "已有盘点任务正在执行，请稍后重试。"
			case errors.Is(err, context.DeadlineExceeded):
				status, message = http.StatusGatewayTimeout, "盘点采集超时，请稍后重试。"
			}
			logger.Warnf("protection report trace=%s actor=%d result=failed status=%d duration=%s error=%v",
				traceID, userID, status, time.Since(started), err)
			ctx.JSON(status, gin.H{"message": message, "request_id": traceID})
			return
		}

		state := "complete"
		if report.Partial {
			state = "partial"
		}
		filename := "aegis-protection-report-" + started.UTC().Format("20060102T150405Z") + ".xlsx"
		ctx.Header("X-Protection-Report-Status", state)
		ctx.Header("X-Protection-Report-Request-ID", traceID)
		ctx.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		ctx.Writer.Header().Add("Access-Control-Expose-Headers", "Content-Disposition, X-Protection-Report-Status, X-Protection-Report-Request-ID")
		ctx.Data(http.StatusOK, protectionWorkbookType, report.Workbook)
		logger.Infof("protection report trace=%s actor=%d result=%s hosts=%d bytes=%d duration=%s",
			traceID, userID, state, report.Hosts, len(report.Workbook), time.Since(started))
	}
}

func protectionReportID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}
