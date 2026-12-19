package redisstore

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"xops-aegis-guard/pkg/db"
)

// Related notification keys share a Redis Cluster slot so enqueue and the
// alert/group claim can be written atomically.
const deliveryPrefix = "xops-aegis-guard:{collected-notifications}:"
const deliveryQueue = deliveryPrefix + "queue"

type Notification struct {
	ID           string
	AlertID      uint
	AlertType    string
	DeviceID     uint
	DepartmentID uint
	RobotID      int
	Title        string
	Text         string
	Due          int64
	Count        int
}

// The 30-minute claim is created only after the message is in the queue.
// Each host/rule aggregation window starts when its first message arrives.
const enqueueNotification = `
if ARGV[4] == '0' and redis.call('EXISTS', KEYS[2]) == 1 then return 0 end
local item = cjson.decode(ARGV[1])
local aggregate = tonumber(ARGV[3]) > 0
if aggregate then
	local existingID = redis.call('GET', KEYS[3])
	if existingID then
		local queued = redis.call('HGET', KEYS[1], existingID)
		if queued then
			local previous = cjson.decode(queued)
			item.ID = existingID
			item.Due = previous.Due
			item.Count = previous.Count + 1
		end
	end
end
redis.call('HSET', KEYS[1], item.ID, cjson.encode(item))
redis.call('SET', KEYS[2], '1', 'PX', ARGV[2])
if aggregate and item.ID == ARGV[5] then
	redis.call('SET', KEYS[3], item.ID, 'PX', ARGV[3])
end
return 1
`

func (s *Store) QueueNotification(ctx context.Context, item Notification, fingerprint, group string, skipWindow bool, interval, mergeWindow time.Duration) error {
	item.Count = 1
	item.Due = time.Now().Add(mergeWindow).UnixMilli()
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	force := "0"
	if skipWindow {
		force = "1"
	}
	keys := []string{deliveryQueue, fmt.Sprintf("%sclaim:%d:%s", deliveryPrefix, item.RobotID, fingerprint), deliveryPrefix + "merge:" + group}
	return db.RedisUniversalClient().Eval(ctx, enqueueNotification, keys, data, interval.Milliseconds(), mergeWindow.Milliseconds(), force, item.ID).Err()
}

func (s *Store) ReadyNotifications(ctx context.Context, now time.Time) ([]Notification, error) {
	queued, err := db.RedisUniversalClient().Eval(ctx, "return redis.call('HVALS', KEYS[1])", []string{deliveryQueue}).StringSlice()
	if err != nil {
		return nil, err
	}
	ready := make([]Notification, 0, len(queued))
	for _, data := range queued {
		var item Notification
		if err := json.Unmarshal([]byte(data), &item); err != nil {
			return nil, err
		}
		if item.Due <= now.UnixMilli() {
			ready = append(ready, item)
		}
	}
	return ready, nil
}

const reserveNotificationSlots = `
local minute = math.floor(tonumber(redis.call('TIME')[1]) / 60)
local stored = redis.call('GET', KEYS[1])
local used = 0
if stored then
	local sep = string.find(stored, ':')
	if tonumber(string.sub(stored, 1, sep-1)) == minute then
		used = tonumber(string.sub(stored, sep+1))
	end
end
local remaining = math.max(0, tonumber(ARGV[2])-used)
if tonumber(ARGV[1]) == 0 then return remaining end
local taken = math.min(tonumber(ARGV[1]), remaining)
if taken > 0 then
	redis.call('SET', KEYS[1], string.format('%d:%d', minute, used+taken), 'EX', 60)
end
return taken
`

func (s *Store) ReserveNotificationSlots(ctx context.Context, robotID, requested, limit int) (int, error) {
	key := deliveryPrefix + "minute:" + strconv.Itoa(robotID)
	return db.RedisUniversalClient().Eval(ctx, reserveNotificationSlots, []string{key}, requested, limit).Int()
}

func (s *Store) AckNotifications(ctx context.Context, ids ...string) error {
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
	}
	return db.RedisUniversalClient().Eval(ctx, "return redis.call('HDEL', KEYS[1], unpack(ARGV))", []string{deliveryQueue}, args...).Err()
}
