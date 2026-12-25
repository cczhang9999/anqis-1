package task

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/robfig/cron/v3"

	"xops-aegis-guard/logger"
	"xops-aegis-guard/pkg/redisstore"
	alertdao "xops-aegis-guard/server/apiserver/alert/dao"
	alertservice "xops-aegis-guard/server/apiserver/alert/service"
	"xops-aegis-guard/server/apiserver/assignmentnotice"
)

const (
	alertSchedule        = "0 * * * * *"   // 每分钟第 0 秒
	deviceSchedule       = "0 */5 * * * *" // 每 5 分钟第 0 秒
	tgSchedule           = "0 */5 * * * *"
	alertCleanupSchedule = "0 0 2 * * *" // 每天凌晨 2 点
)

// StartJob starts all in-process scheduled jobs, matching the
// xops-waf-new/server/task pattern. It does not depend on system crontab.
func StartJob() *cron.Cron {
	scheduler := cron.New(cron.WithSeconds())
	if _, err := scheduler.AddFunc(alertSchedule, collectAlerts); err != nil {
		logger.Errorf("register alert task failed: %v", err)
	}
	if _, err := scheduler.AddFunc(deviceSchedule, syncDevices); err != nil {
		logger.Errorf("register device task failed: %v", err)
	}
	if _, err := scheduler.AddFunc("*/10 * * * * *", processAssignmentNotices); err != nil {
		logger.Errorf("register assignment notice task failed: %v", err)
	}
	if _, err := scheduler.AddFunc(tgSchedule, remindTG); err != nil {
		logger.Errorf("register tg remind task failed: %v", err)
	}
	if _, err := scheduler.AddFunc(alertCleanupSchedule, cleanupConfirmedAlerts); err != nil {
		logger.Errorf("register alert cleanup task failed: %v", err)
	}
	scheduler.Start()
	logger.Infof("internal task scheduler started: alert_schedule=%s device_schedule=%s alert_cleanup_schedule=%s", alertSchedule, deviceSchedule, alertCleanupSchedule)
	return scheduler
}

var syncing atomic.Bool

func cleanupConfirmedAlerts() {
	err := redisstore.New().WithRenewingLock(context.Background(), "alert-cleanup", 5*time.Minute, func(ctx context.Context) error {
		started := time.Now()
		before := started.AddDate(0, -3, 0)
		deleted, err := alertdao.CleanupConfirmedBefore(ctx, before)
		logger.Infof("alert cleanup task: before=%s deleted=%d duration=%s", before.Format(time.RFC3339), deleted, time.Since(started))
		return err
	})
	if errors.Is(err, redisstore.ErrLockHeld) {
		logger.Info("alert cleanup task skipped: previous round still running")
	} else if err != nil {
		logger.Errorf("alert cleanup task failed: %v", err)
	}
}

func collectAlerts() {
	if err := alertservice.CollectNow(); errors.Is(err, redisstore.ErrLockHeld) {
		logger.Info("alert task skipped: previous round still running")
	} else if err != nil {
		logger.Errorf("collect aliyun alerts failed: %v", err)
	}
}

func syncDevices() {
	if err := RunDeviceSync(); errors.Is(err, redisstore.ErrLockHeld) {
		logger.Info("device sync task skipped: previous round still running")
	} else if err != nil {
		logger.Errorf("device sync task failed: %v", err)
	}
}

// RunDeviceSync shares the same lease across HTTP and scheduled runs.
func RunDeviceSync() error {
	if !syncing.CompareAndSwap(false, true) {
		return redisstore.ErrLockHeld
	}
	defer syncing.Store(false)
	return redisstore.New().WithRenewingLock(context.Background(), "device-sync", 4*time.Minute, func(ctx context.Context) error {
		started := time.Now()
		logger.Info("device sync task start")
		defer func() {
			elapsed := time.Since(started)
			logger.Infof("device sync task end: duration=%s", elapsed)
			if elapsed > 30*time.Second {
				logger.Warnf("device sync task slow: duration=%s", elapsed)
			}
		}()
		if err := alertservice.SyncDevices(ctx); err != nil {
			return fmt.Errorf("sync aliyun devices: %w", err)
		}
		if err := alertservice.RebindUnassociated(ctx); err != nil {
			return fmt.Errorf("rebind unassociated alerts: %w", err)
		}
		if err := alertservice.RefreshSparseMessages(ctx); err != nil {
			return fmt.Errorf("refresh sparse alert messages: %w", err)
		}
		return nil
	})
}

func processAssignmentNotices() {
	release, err := redisstore.New().AcquireNamedLock("assignment-notices", 5*time.Minute)
	if err != nil {
		return
	}
	defer release()
	if err := assignmentnotice.ProcessDue(); err != nil {
		logger.Errorf("process assignment notices: %v", err)
	}
}

// remindTG 扫描绑定了 TG 告警群的部门，把超过 30 分钟无人确认的告警提醒到 TG 群。
// 用分布式锁避免多副本重复发送。
func remindTG() {
	release, err := redisstore.New().AcquireNamedLock("tg-remind", 4*time.Minute)
	if err != nil {
		return
	}
	defer release()
	if err := alertservice.RemindUnconfirmedToTG(); err != nil {
		logger.Errorf("tg remind task failed: %v", err)
	}
}
