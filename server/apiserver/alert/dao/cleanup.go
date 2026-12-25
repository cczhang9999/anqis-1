package dao

import (
	"context"
	"time"

	"xops-aegis-guard/pkg/db"
	"xops-aegis-guard/server/apiserver/alert/model"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const alertCleanupBatchSize = 500

// CleanupConfirmedBefore permanently removes fully confirmed alerts whose last
// confirmation is strictly before the cutoff, together with their occurrences.
// Each batch commits independently so large backlogs do not hold one long transaction.
func CleanupConfirmedBefore(ctx context.Context, before time.Time) (int64, error) {
	return cleanupConfirmedBefore(db.GetOrm().WithContext(ctx), before)
}

func cleanupConfirmedBefore(orm *gorm.DB, before time.Time) (int64, error) {
	var total int64
	for {
		var deleted int64
		err := orm.Transaction(func(tx *gorm.DB) error {
			var ids []uint
			// Collection and confirmation also lock the aggregate before changing
			// occurrences. Keep that order so an alert cannot reopen during deletion.
			if err := tx.Model(&model.SecurityAlert{}).
				Clauses(clause.Locking{Strength: "UPDATE"}).
				Where("status = ? AND pending_count = 0 AND confirmed_at < ?", "confirmed", before).
				Where(`NOT EXISTS (SELECT 1 FROM security_alert_occurrences o
					WHERE o.alert_id = security_alerts.id AND (o.confirmed_at IS NULL OR o.confirmed_at >= ?))`, before).
				Order("id ASC").Limit(alertCleanupBatchSize).Pluck("id", &ids).Error; err != nil {
				return err
			}
			if len(ids) == 0 {
				return nil
			}
			if err := tx.Where("alert_id IN ?", ids).Delete(&model.AlertOccurrence{}).Error; err != nil {
				return err
			}
			result := tx.Where("id IN ?", ids).Delete(&model.SecurityAlert{})
			deleted = result.RowsAffected
			return result.Error
		})
		if err != nil {
			return total, err
		}
		total += deleted
		if deleted == 0 {
			return total, nil
		}
	}
}
