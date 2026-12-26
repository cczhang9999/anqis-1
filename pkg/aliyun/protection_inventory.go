package aliyun

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"xops-aegis-guard/logger"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	"github.com/alibabacloud-go/tea/dara"
)

const (
	inventoryPageSize        = 100
	inventoryPageConcurrency = 4
	inventoryReadTimeout     = 4 * time.Second
	assetOperation           = "DescribeCloudCenterInstances"
	defenseOperation         = "DescribeSuspiciousUUIDConfig"
)

type InventoryAsset struct {
	UUID            string `json:"Uuid"`
	InstanceID      string `json:"InstanceId"`
	Name            string `json:"InstanceName"`
	PrivateIP       string `json:"IntranetIp"`
	Region          string `json:"RegionId"`
	RegionFallback  string `json:"Region"`
	AssetType       string `json:"AssetType"`
	Group           string `json:"GroupTrace"`
	OS              string `json:"Os"`
	OSName          string `json:"OsName"`
	Status          string `json:"Status"`
	ClientStatus    string `json:"ClientStatus"`
	ClientSubStatus string `json:"ClientSubStatus"`
	Bound           *bool  `json:"Bind"`
	AuthVersion     *int32 `json:"AuthVersion"`
	AuthVersionName string `json:"AuthVersionName"`
	RequestID       string `json:"-"`
}

type DefenseEvidence struct {
	Enabled   map[string]struct{}
	RequestID string
	Count     *int
	Issue     string
}

type AccountInventory struct {
	Name           string
	Type           string
	Endpoint       string
	EndpointRegion string
	Assets         []InventoryAsset
	Defenses       map[string]DefenseEvidence
}

type inventoryPage struct {
	Success   *bool
	RequestID string
	PageInfo  *struct {
		CurrentPage *int
		PageSize    *int
		Count       *int
		TotalCount  *int
	}
	Instances []*InventoryAsset
}

type defenseResponse struct {
	RequestID string
	Count     *int
	UUIDList  []string
}

type inventoryRequest func(ctx context.Context, operation, scope string, query map[string]*string, out any) error

// The SDK's default client rewrites its HTTP timeout on every call. Keep a
// fixed timeout and reuse the SDK transport across concurrent report requests.
type inventoryHTTPClient struct {
	init   sync.Once
	client http.Client
}

func (c *inventoryHTTPClient) Call(req *http.Request, transport *http.Transport) (*http.Response, error) {
	c.init.Do(func() {
		c.client.Transport = transport
		c.client.Timeout = inventoryReadTimeout
	})
	return c.client.Do(req)
}

// PullProtectionInventory keeps each account's asset and defense queries on
// the same SAS endpoint. Any incomplete asset scope invalidates the report.
func (c *Clients) PullProtectionInventory(ctx context.Context, traceID string, defenseTypes []string) ([]AccountInventory, error) {
	if c == nil || len(c.configuredAccounts) == 0 {
		return nil, errors.New("没有已配置的 AQS / ULT 账号")
	}
	inventory := make([]AccountInventory, len(c.configuredAccounts))
	queries := make([]inventoryRequest, len(inventory))
	accounts := make(map[string]bool)
	for i, account := range c.configuredAccounts {
		name := strings.TrimSpace(account.Account.Name)
		if name == "" || accounts[name] {
			return nil, fmt.Errorf("盘点账号名称为空或重复 account=%q", name)
		}
		accounts[name] = true
		if account.Client == nil {
			return nil, fmt.Errorf("盘点账号未初始化 account=%q", name)
		}
		endpoint := stringValue(account.Client.Endpoint)
		region := account.Account.RegionID
		httpClient := &inventoryHTTPClient{}
		defer func() {
			if httpClient.client.Transport != nil {
				httpClient.client.CloseIdleConnections()
			}
		}()
		cfg := (&openapi.Config{}).SetAccessKeyId(account.Account.AccessKey).
			SetAccessKeySecret(account.Account.AccessKeySecret).SetEndpoint(endpoint).SetRegionId(region).
			SetHttpClient(httpClient)
		api, err := openapi.NewClient(cfg)
		if err != nil {
			return nil, fmt.Errorf("初始化盘点云客户端失败 account=%q", name)
		}
		api.DisableSDKError = dara.Bool(true)
		queries[i] = func(ctx context.Context, operation, scope string, args map[string]*string, out any) error {
			return queryInventory(ctx, api, traceID, name, operation, scope, args, out)
		}
		inventory[i] = AccountInventory{
			Name: name, Type: strings.ToUpper(strings.TrimSpace(account.Account.Type)),
			Endpoint: endpoint, EndpointRegion: region,
			Defenses: make(map[string]DefenseEvidence, len(defenseTypes)),
		}
	}
	collectionCtx, stopCollection := context.WithTimeout(ctx, 95*time.Second)
	defer stopCollection()
	for i := range inventory {
		account := &inventory[i]
		assets, err := pullInventoryAssets(collectionCtx, queries[i])
		if err != nil {
			return nil, fmt.Errorf("account=%q endpoint=%q: %w", account.Name, account.Endpoint, err)
		}
		account.Assets = assets
	}
	for i := range inventory {
		account := &inventory[i]
		for _, kind := range defenseTypes {
			moduleCtx, cancel := context.WithTimeout(collectionCtx, 8*time.Second)
			evidence := pullDefenseEvidence(moduleCtx, queries[i], kind)
			cancel()
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if evidence.Issue != "" {
				logger.Warnf("protection inventory trace=%s account=%q endpoint=%q type=%s upstream_request_id=%q issue=%s",
					traceID, account.Name, account.Endpoint, kind, evidence.RequestID, evidence.Issue)
			}
			account.Defenses[kind] = evidence
		}
	}
	return inventory, ctx.Err()
}

func pullInventoryAssets(ctx context.Context, query inventoryRequest) ([]InventoryAsset, error) {
	first, err := fetchInventoryPage(ctx, query, 1)
	if err != nil {
		return nil, err
	}
	total, pageSize := *first.PageInfo.TotalCount, *first.PageInfo.PageSize
	var assets []InventoryAsset
	seenUUID := make(map[string]bool)
	seenInstance := make(map[[3]string]bool)
	seenPage := make(map[[32]byte]bool)

	appendPage := func(page int, response inventoryPage) error {
		info := response.PageInfo
		remaining := total - len(assets)
		if *info.TotalCount != total || *info.PageSize != pageSize ||
			len(response.Instances) != min(remaining, pageSize) {
			return response.invalid(page, "总量、页大小或当前页数量不一致")
		}
		pageJSON, err := json.Marshal(response.Instances)
		if err != nil {
			return response.invalid(page, "无法核对当前页资产记录")
		}
		digest := sha256.Sum256(pageJSON)
		if seenPage[digest] {
			return response.invalid(page, "重复资产页")
		}
		seenPage[digest] = true
		for _, asset := range response.Instances {
			if asset == nil {
				return response.invalid(page, "资产记录为空")
			}
			asset.UUID = strings.TrimSpace(asset.UUID)
			asset.Region = strings.TrimSpace(firstNonEmpty(asset.Region, asset.RegionFallback))
			asset.Group = strings.TrimSpace(asset.Group)
			asset.AssetType = strings.TrimSpace(asset.AssetType)
			if asset.UUID != "" {
				if seenUUID[asset.UUID] {
					return response.invalid(page, "存在重复 UUID")
				}
				seenUUID[asset.UUID] = true
			} else if instanceID := strings.TrimSpace(asset.InstanceID); instanceID != "" {
				key := [3]string{asset.Region, asset.AssetType, instanceID}
				if seenInstance[key] {
					return response.invalid(page, "缺少 UUID 的资产在同地域及类型存在重复实例 ID")
				}
				seenInstance[key] = true
			}
			asset.RequestID = response.RequestID
			assets = append(assets, *asset)
		}
		return nil
	}
	if err := appendPage(1, first); err != nil {
		return nil, err
	}
	for page := 2; len(assets) < total; {
		remainingPages := 1 + (total-len(assets)-1)/pageSize
		pages, err := fetchInventoryBatch(ctx, query, page, min(remainingPages, inventoryPageConcurrency))
		if err != nil {
			return nil, err
		}
		for i, response := range pages {
			if err := appendPage(page+i, response); err != nil {
				return nil, err
			}
		}
		page += len(pages)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return assets, nil
}

func fetchInventoryBatch(ctx context.Context, query inventoryRequest, firstPage, count int) ([]inventoryPage, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pages := make([]inventoryPage, count)
	var pending sync.WaitGroup
	var fail sync.Once
	var firstErr error
	for i := range pages {
		pending.Add(1)
		go func(index int) {
			defer pending.Done()
			response, err := fetchInventoryPage(ctx, query, firstPage+index)
			if err != nil {
				fail.Do(func() {
					firstErr = err
					cancel()
				})
				return
			}
			pages[index] = response
		}(i)
	}
	pending.Wait()
	return pages, firstErr
}

func fetchInventoryPage(ctx context.Context, query inventoryRequest, page int) (inventoryPage, error) {
	var response inventoryPage
	scope := strconv.Itoa(page)
	if err := query(ctx, assetOperation, scope, map[string]*string{
		"CurrentPage": stringPtr(scope), "PageSize": stringPtr(strconv.Itoa(inventoryPageSize)),
		"Lang": stringPtr("zh"), "MachineTypes": stringPtr("ecs"), "NoGroupTrace": stringPtr("true"),
	}, &response); err != nil {
		return response, fmt.Errorf("资产查询失败 page=%d: %w", page, err)
	}
	info := response.PageInfo
	if response.Success == nil || !*response.Success || info == nil ||
		info.CurrentPage == nil || *info.CurrentPage != page ||
		info.TotalCount == nil || *info.TotalCount < 0 ||
		info.PageSize == nil || *info.PageSize <= 0 ||
		info.Count == nil || *info.Count != len(response.Instances) {
		return response, response.invalid(page, "返回状态、页码或数量无效")
	}
	return response, nil
}

func (p inventoryPage) invalid(page int, reason string) error {
	return fmt.Errorf("资产分页无法核对 page=%d upstream_request_id=%q: %s", page, p.RequestID, reason)
}

func pullDefenseEvidence(ctx context.Context, query inventoryRequest, kind string) DefenseEvidence {
	var response defenseResponse
	err := query(ctx, defenseOperation, kind, map[string]*string{"Type": stringPtr(kind)}, &response)
	evidence := DefenseEvidence{RequestID: response.RequestID, Count: response.Count}
	if err != nil {
		var apiErr *inventoryAPIError
		if errors.As(err, &apiErr) {
			evidence.RequestID = apiErr.requestID
		}
		evidence.Issue = err.Error()
		if errors.Is(err, context.DeadlineExceeded) {
			evidence.Issue = "防护项查询超时"
		}
		return evidence
	}
	enabled := make(map[string]struct{}, len(response.UUIDList))
	for _, uuid := range response.UUIDList {
		if uuid = strings.TrimSpace(uuid); uuid != "" {
			enabled[uuid] = struct{}{}
		}
	}
	if response.Count == nil || *response.Count != len(enabled) || len(response.UUIDList) != len(enabled) {
		evidence.Issue = "生效名单数量与有效 UUID 不一致"
		return evidence
	}
	evidence.Enabled = enabled
	return evidence
}

type inventoryAPIError struct {
	status    int
	code      string
	requestID string
	retryable bool
}

func (e *inventoryAPIError) Error() string {
	return fmt.Sprintf("云端调用失败 status=%d code=%q upstream_request_id=%q", e.status, e.code, e.requestID)
}

func queryInventory(ctx context.Context, client *openapi.Client, traceID, account, operation, scope string, args map[string]*string, out any) error {
	// GetRpcHeaders clears a field on the SDK client during each call.
	api := *client
	params := (&openapi.Params{}).SetAction(operation).SetVersion("2018-12-03").
		SetProtocol("HTTPS").SetPathname("/").SetMethod("POST").SetAuthType("AK").SetStyle("RPC").
		SetReqBodyType("formData").SetBodyType("json")
	req := &openapi.OpenApiRequest{Query: args}
	runtime := (&dara.RuntimeOptions{}).SetConnectTimeout(2500).
		SetReadTimeout(int(inventoryReadTimeout / time.Millisecond)).SetMaxIdleConns(inventoryPageConcurrency)
	var failure *inventoryAPIError
	for attempt := 1; attempt <= 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		started := time.Now()
		result, err := api.CallApiWithCtx(ctx, params, req, runtime)
		if err == nil {
			body, ok := result["body"].(map[string]any)
			if !ok {
				return errors.New("云端响应缺少数据体")
			}
			requestID := stringFromAny(mapValueFold(body, "RequestId"))
			logger.Infof("protection inventory trace=%s account=%q action=%s scope=%s upstream_request_id=%q duration=%s",
				traceID, account, operation, scope, requestID, time.Since(started))
			data, err := json.Marshal(body)
			if err != nil || json.Unmarshal(data, out) != nil {
				return fmt.Errorf("云端响应格式无法解析 upstream_request_id=%q", requestID)
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		failure = classifyInventoryError(err)
		logger.Warnf("protection inventory trace=%s account=%q action=%s scope=%s attempt=%d duration=%s error=%v",
			traceID, account, operation, scope, attempt, time.Since(started), failure)
		if !failure.retryable || attempt == 3 {
			return failure
		}
		timer := time.NewTimer(time.Duration(attempt) * 400 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return failure
}

func classifyInventoryError(err error) *inventoryAPIError {
	var apiErr interface {
		GetStatusCode() *int
		GetRequestId() *string
	}
	var transport net.Error
	switch {
	case errors.As(err, &apiErr):
		status := dara.IntValue(apiErr.GetStatusCode())
		result := &inventoryAPIError{status: status, requestID: stringValue(apiErr.GetRequestId())}
		switch value := apiErr.(type) {
		case *openapi.ClientError:
			result.code = stringValue(value.Code)
		case *openapi.ServerError:
			result.code = stringValue(value.Code)
		case *openapi.ThrottlingError:
			result.code = stringValue(value.Code)
			result.retryable = true
		}
		result.retryable = result.retryable || status == 408 || status == 429 || status >= 500
		return result
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &transport):
		return &inventoryAPIError{code: "TransportError", retryable: true}
	default:
		return &inventoryAPIError{code: "ResponseError"}
	}
}
