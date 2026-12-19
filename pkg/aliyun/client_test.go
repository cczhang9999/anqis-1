package aliyun

import (
	"context"
	"reflect"
	"sync"
	"testing"

	"xops-aegis-guard/config"
	"xops-aegis-guard/desensitize"

	cloudopenapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
)

func TestConcurrentIncidentCacheReadAndMask(t *testing.T) {
	const uuid = "incident"
	const password = "test-only-secret"
	original := []map[string]any{{
		"AlertDetail": map[string]any{"password": password},
		"ExtendContent": []any{
			map[string]any{"password": password},
		},
		"EntityList": []map[string]any{
			{"password": password},
		},
	}}
	cacheKey := "test:" + uuid
	clients := &Clients{
		incidentAlertCache: map[string]incidentAlertCacheEntry{
			cacheKey: {UpdateTime: 123, Alerts: cloneMaps(original)},
		},
	}
	account := AccountClient{Account: config.Aliyun{Name: "test"}, SIEMAPI: &cloudopenapi.Client{}}
	masker := desensitize.NewMasker(&config.Desensitize{
		Enabled: true,
		Rules:   []config.Rule{{Fields: []string{"password"}, Type: "mask", Replace: "*"}},
	})
	documentDetail := original[0]["AlertDetail"].(map[string]any)
	documentDetail["password"] = "changed after caching"
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for attempt := 0; attempt < 50; attempt++ {
				alerts, err := clients.pullIncidentAlertDetails(context.Background(), account, uuid, 123, nil)
				if err != nil {
					t.Error(err)
					return
				}
				masked := masker.Apply(alerts).([]map[string]any)
				rawDetail := alerts[0]["AlertDetail"].(map[string]any)
				if rawDetail["password"] != password {
					t.Errorf("cache read or masking changed original detail: %v", rawDetail)
					return
				}
				if reflect.DeepEqual(alerts, masked) {
					t.Error("configured password masking did not change the returned copy")
					return
				}
				rawDetail["password"] = "changed after reading"
				alerts[0]["ExtendContent"].([]any)[0].(map[string]any)["password"] = "changed after reading"
				alerts[0]["EntityList"].([]map[string]any)[0]["password"] = "changed after reading"
			}
		}()
	}
	close(start)
	wg.Wait()
	stored := clients.incidentAlertCache[cacheKey].Alerts
	if stored[0]["AlertDetail"].(map[string]any)["password"] != password ||
		stored[0]["ExtendContent"].([]any)[0].(map[string]any)["password"] != password ||
		stored[0]["EntityList"].([]map[string]any)[0]["password"] != password {
		t.Fatalf("cached nested containers were changed: %v", stored)
	}
}
