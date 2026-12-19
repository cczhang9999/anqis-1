package dao

import (
	"errors"
	"time"

	"xops-aegis-guard/logger"
	"xops-aegis-guard/pkg/cache"
	"xops-aegis-guard/pkg/db"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const fallbackRobotKey = "xops-aegis-guard:department-fallback-robot:mysql"
const fallbackConfigID = 1

var ErrFallbackUnconfigured = errors.New("请在部门告警群配置中设置未分组告警默认群")

type FallbackRobotConfig struct {
	ID      uint `gorm:"primaryKey;autoIncrement:false" json:"-"`
	RobotID int  `gorm:"not null" json:"robot_id"`
}

func (FallbackRobotConfig) TableName() string { return "department_fallback_config" }

func GetFallbackRobotID() (int, error) {
	var config FallbackRobotConfig
	if err := cache.Get(fallbackRobotKey, &config); err == nil && config.RobotID > 0 {
		return config.RobotID, nil
	}
	return loadFallbackRobotID()
}

// CheckFallbackRobotConfigured reads MySQL directly during startup.
func CheckFallbackRobotConfigured() error {
	_, err := loadFallbackRobotID()
	return err
}

func loadFallbackRobotID() (int, error) {
	var config FallbackRobotConfig
	err := db.GetOrm().Take(&config, fallbackConfigID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && config.RobotID <= 0) {
		return 0, ErrFallbackUnconfigured
	}
	if err != nil {
		return 0, err
	}
	// Populate only an empty cache entry so a slow reader cannot overwrite a
	// value published by a more recent save.
	if _, err := cache.SetNX(fallbackRobotKey, config, time.Minute); err != nil {
		logger.Warnf("cache fallback robot config failed: %v", err)
	}
	return config.RobotID, nil
}

func SaveFallbackRobotID(robotID int) error {
	config := FallbackRobotConfig{ID: fallbackConfigID, RobotID: robotID}
	if err := db.GetOrm().Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "id"}},
		DoUpdates: clause.AssignmentColumns([]string{"robot_id"}),
	}).Create(&config).Error; err != nil {
		return err
	}
	if _, err := cache.Del(fallbackRobotKey); err != nil {
		logger.Warnf("invalidate fallback robot cache failed: %v", err)
	}
	return nil
}
