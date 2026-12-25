package applet

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultCloudflareBaseURL = "https://api.cloudflare.com"
	defaultAliDNSBaseURL     = "https://alidns.aliyuncs.com/"
	defaultDNSPodBaseURL     = "https://dnspod.tencentcloudapi.com/"
)

// ProviderConfig holds injectable endpoints, HTTP client, and clock for offline tests.
type ProviderConfig struct {
	CloudflareBaseURL string
	AliDNSBaseURL     string
	DNSPodBaseURL     string
	Client            *http.Client
	Now               func() time.Time
}

func (c ProviderConfig) client() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return defaultOutboundHTTPClient()
}

func (c ProviderConfig) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c ProviderConfig) cfBase() string {
	if strings.TrimSpace(c.CloudflareBaseURL) != "" {
		return strings.TrimRight(c.CloudflareBaseURL, "/")
	}
	return defaultCloudflareBaseURL
}

func (c ProviderConfig) aliBase() string {
	if strings.TrimSpace(c.AliDNSBaseURL) != "" {
		return c.AliDNSBaseURL
	}
	return defaultAliDNSBaseURL
}

func (c ProviderConfig) dnspodBase() string {
	if strings.TrimSpace(c.DNSPodBaseURL) != "" {
		return c.DNSPodBaseURL
	}
	return defaultDNSPodBaseURL
}

type providerOutcome struct {
	Changed bool
	Message string
}

func syncTaskWithProvider(ctx context.Context, cfg ProviderConfig, task *Task, ip string) (providerOutcome, error) {
	var (
		out providerOutcome
		err error
	)
	switch task.Provider {
	case ProviderCloudflare:
		out, err = syncCloudflare(ctx, cfg, task, ip)
	case ProviderAliDNS:
		out, err = syncAliDNS(ctx, cfg, task, ip)
	case ProviderDNSPod:
		out, err = syncDNSPod(ctx, cfg, task, ip)
	case ProviderWebhook:
		out, err = syncWebhook(ctx, cfg, task, ip)
	default:
		return providerOutcome{}, fmt.Errorf("不支持的服务商：%s", task.Provider)
	}
	if err != nil {
		return providerOutcome{}, fmt.Errorf("%s", scrubSecrets(err.Error(), task))
	}
	out.Message = scrubSecrets(out.Message, task)
	return out, nil
}

// ---- Cloudflare API v4 ----

type cfAPIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfZoneResp struct {
	Success bool         `json:"success"`
	Errors  []cfAPIError `json:"errors"`
	Result  []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"result"`
}

type cfRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

type cfListResp struct {
	Success bool         `json:"success"`
	Errors  []cfAPIError `json:"errors"`
	Result  []cfRecord   `json:"result"`
}

type cfMutateResp struct {
	Success bool         `json:"success"`
	Errors  []cfAPIError `json:"errors"`
}

func cfErrorText(errs []cfAPIError, status int) string {
	if len(errs) > 0 && errs[0].Message != "" {
		return fmt.Sprintf("Cloudflare 接口错误（%d）：%s", errs[0].Code, errs[0].Message)
	}
	return fmt.Sprintf("Cloudflare 请求失败（HTTP %d）", status)
}

func cfDoJSON(ctx context.Context, client *http.Client, method, endpoint, token string, body any, out any) (int, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, rdr)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, formatNetErr("连接 Cloudflare 接口失败", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("读取 Cloudflare 响应失败")
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("解析 Cloudflare 响应失败（HTTP %d）", resp.StatusCode)
		}
	}
	return resp.StatusCode, nil
}

func syncCloudflare(ctx context.Context, cfg ProviderConfig, task *Task, ip string) (providerOutcome, error) {
	token := strings.TrimSpace(task.Token)
	if token == "" {
		return providerOutcome{}, fmt.Errorf("缺少 Cloudflare API Token")
	}
	domain, err := normalizeDomain(task.Domain)
	if err != nil {
		return providerOutcome{}, err
	}
	base := cfg.cfBase()
	client := cfg.client()

	zoneID := strings.TrimSpace(task.ZoneID)
	if zoneID == "" {
		candidates := candidateZones(domain, task.Zone)
		for _, cand := range candidates {
			var zr cfZoneResp
			u := base + "/client/v4/zones?name=" + url.QueryEscape(cand)
			status, err := cfDoJSON(ctx, client, http.MethodGet, u, token, nil, &zr)
			if err != nil {
				return providerOutcome{}, err
			}
			if status >= 400 || !zr.Success {
				return providerOutcome{}, fmt.Errorf("%s", cfErrorText(zr.Errors, status))
			}
			if len(zr.Result) > 0 && zr.Result[0].ID != "" {
				zoneID = zr.Result[0].ID
				break
			}
		}
		if zoneID == "" {
			return providerOutcome{}, fmt.Errorf("未找到域名 %s 对应的 Cloudflare Zone，请检查 Token 权限或手动填写 Zone ID", domain)
		}
	}

	var lr cfListResp
	listURL := fmt.Sprintf("%s/client/v4/zones/%s/dns_records?type=%s&name=%s",
		base, url.PathEscape(zoneID), url.QueryEscape(task.RecordType), url.QueryEscape(domain))
	status, err := cfDoJSON(ctx, client, http.MethodGet, listURL, token, nil, &lr)
	if err != nil {
		return providerOutcome{}, err
	}
	if status >= 400 || !lr.Success {
		return providerOutcome{}, fmt.Errorf("%s", cfErrorText(lr.Errors, status))
	}

	ttl := task.TTL
	if ttl <= 1 {
		ttl = 1 // Cloudflare automatic TTL
	}
	payload := map[string]any{
		"type":    task.RecordType,
		"name":    domain,
		"content": ip,
		"ttl":     ttl,
		"proxied": task.Proxied,
	}

	if len(lr.Result) > 0 {
		existing := lr.Result[0]
		if equalIP(existing.Content, ip) && existing.Proxied == task.Proxied {
			return providerOutcome{Changed: false, Message: "Cloudflare 记录已最新，无需更新"}, nil
		}
		var mr cfMutateResp
		updateURL := fmt.Sprintf("%s/client/v4/zones/%s/dns_records/%s",
			base, url.PathEscape(zoneID), url.PathEscape(existing.ID))
		status, err = cfDoJSON(ctx, client, http.MethodPut, updateURL, token, payload, &mr)
		if err != nil {
			return providerOutcome{}, err
		}
		if status >= 400 || !mr.Success {
			return providerOutcome{}, fmt.Errorf("%s", cfErrorText(mr.Errors, status))
		}
		return providerOutcome{Changed: true, Message: "已更新 Cloudflare 记录"}, nil
	}

	var mr cfMutateResp
	createURL := fmt.Sprintf("%s/client/v4/zones/%s/dns_records", base, url.PathEscape(zoneID))
	status, err = cfDoJSON(ctx, client, http.MethodPost, createURL, token, payload, &mr)
	if err != nil {
		return providerOutcome{}, err
	}
	if status >= 400 || !mr.Success {
		return providerOutcome{}, fmt.Errorf("%s", cfErrorText(mr.Errors, status))
	}
	return providerOutcome{Changed: true, Message: "已创建 Cloudflare 记录"}, nil
}

// ---- AliDNS RPC API v2015-01-09 (HMAC-SHA1) ----

func alidnsEncode(s string) string {
	esc := url.QueryEscape(s)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}

func alidnsSign(method string, params map[string]string, accessSecret string) (canonicalQuery, signature string) {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, alidnsEncode(k)+"="+alidnsEncode(params[k]))
	}
	canonicalQuery = strings.Join(parts, "&")
	stringToSign := strings.ToUpper(method) + "&" + alidnsEncode("/") + "&" + alidnsEncode(canonicalQuery)
	mac := hmac.New(sha1.New, []byte(accessSecret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	signature = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return canonicalQuery, signature
}

func randomNonce() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func alidnsCall(ctx context.Context, cfg ProviderConfig, accessKey, accessSecret, action string, extra map[string]string, out any) error {
	params := map[string]string{
		"Action":           action,
		"Format":           "JSON",
		"Version":          "2015-01-09",
		"AccessKeyId":      strings.TrimSpace(accessKey),
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        cfg.now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   randomNonce(),
	}
	for k, v := range extra {
		params[k] = v
	}
	canonical, sig := alidnsSign(http.MethodGet, params, strings.TrimSpace(accessSecret))
	sep := "?"
	base := cfg.aliBase()
	if strings.Contains(base, "?") {
		sep = "&"
	}
	fullURL := base + sep + canonical + "&Signature=" + alidnsEncode(sig)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}
	resp, err := cfg.client().Do(req)
	if err != nil {
		return formatNetErr("连接阿里云 DNS 接口失败", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("读取阿里云 DNS 响应失败")
	}
	var errResp struct {
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}
	_ = json.Unmarshal(data, &errResp)
	if resp.StatusCode >= 400 || errResp.Code != "" {
		if errResp.Code != "" {
			return fmt.Errorf("阿里云 DNS 错误（%s）：%s", errResp.Code, errResp.Message)
		}
		return fmt.Errorf("阿里云 DNS 请求失败（HTTP %d）", resp.StatusCode)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("解析阿里云 DNS 响应失败")
		}
	}
	return nil
}

func syncAliDNS(ctx context.Context, cfg ProviderConfig, task *Task, ip string) (providerOutcome, error) {
	if strings.TrimSpace(task.AccessKey) == "" || strings.TrimSpace(task.AccessSecret) == "" {
		return providerOutcome{}, fmt.Errorf("缺少阿里云 AccessKey ID 或 AccessKey Secret")
	}
	zone, rr, err := splitDomain(task.Domain, task.Zone)
	if err != nil {
		return providerOutcome{}, err
	}
	fullDomain := zone
	if rr != "@" {
		fullDomain = rr + "." + zone
	}
	var listResp struct {
		DomainRecords struct {
			Record []struct {
				RecordId string `json:"RecordId"`
				RR       string `json:"RR"`
				Type     string `json:"Type"`
				Value    string `json:"Value"`
				TTL      int    `json:"TTL"`
			} `json:"Record"`
		} `json:"DomainRecords"`
	}
	err = alidnsCall(ctx, cfg, task.AccessKey, task.AccessSecret, "DescribeSubDomainRecords", map[string]string{
		"SubDomain":  fullDomain,
		"DomainName": zone,
		"Type":       task.RecordType,
	}, &listResp)
	if err != nil {
		return providerOutcome{}, err
	}
	ttl := task.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	for _, rec := range listResp.DomainRecords.Record {
		if rec.RecordId == "" {
			continue
		}
		if equalIP(rec.Value, ip) {
			return providerOutcome{Changed: false, Message: "阿里云 DNS 记录已最新，无需更新"}, nil
		}
		err = alidnsCall(ctx, cfg, task.AccessKey, task.AccessSecret, "UpdateDomainRecord", map[string]string{
			"RecordId": rec.RecordId,
			"RR":       rr,
			"Type":     task.RecordType,
			"Value":    ip,
			"TTL":      strconv.Itoa(ttl),
		}, nil)
		if err != nil {
			return providerOutcome{}, err
		}
		return providerOutcome{Changed: true, Message: "已更新阿里云 DNS 记录"}, nil
	}
	err = alidnsCall(ctx, cfg, task.AccessKey, task.AccessSecret, "AddDomainRecord", map[string]string{
		"DomainName": zone,
		"RR":         rr,
		"Type":       task.RecordType,
		"Value":      ip,
		"TTL":        strconv.Itoa(ttl),
	}, nil)
	if err != nil {
		return providerOutcome{}, err
	}
	return providerOutcome{Changed: true, Message: "已创建阿里云 DNS 记录"}, nil
}

// ---- DNSPod Tencent Cloud API v3 (TC3-HMAC-SHA256) ----

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func tc3Sign(secretID, secretKey, service, host, action string, payload []byte, now time.Time) (authorization, timestamp string) {
	ts := now.UTC().Unix()
	timestamp = strconv.FormatInt(ts, 10)
	date := now.UTC().Format("2006-01-02")

	contentType := "application/json; charset=utf-8"
	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-tc-action:%s\n",
		contentType, strings.ToLower(host), strings.ToLower(action))
	signedHeaders := "content-type;host;x-tc-action"
	canonicalRequest := "POST\n/\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + sha256Hex(payload)

	credentialScope := fmt.Sprintf("%s/%s/tc3_request", date, service)
	stringToSign := "TC3-HMAC-SHA256\n" + timestamp + "\n" + credentialScope + "\n" + sha256Hex([]byte(canonicalRequest))

	secretDate := hmacSHA256([]byte("TC3"+secretKey), []byte(date))
	secretService := hmacSHA256(secretDate, []byte(service))
	secretSigning := hmacSHA256(secretService, []byte("tc3_request"))
	signature := hex.EncodeToString(hmacSHA256(secretSigning, []byte(stringToSign)))

	authorization = fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		secretID, credentialScope, signedHeaders, signature)
	return authorization, timestamp
}

type dnspodErrPayload struct {
	Code    string `json:"Code"`
	Message string `json:"Message"`
}

func dnspodCall(ctx context.Context, cfg ProviderConfig, secretID, secretKey, action string, body any, out any) (*dnspodErrPayload, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	endpoint := cfg.dnspodBase()
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("DNSPod 接口地址无效")
	}
	auth, ts := tc3Sign(strings.TrimSpace(secretID), strings.TrimSpace(secretKey), "dnspod", u.Host, action, payload, cfg.now())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Host", u.Host)
	req.Header.Set("Authorization", auth)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", "2021-03-23")
	req.Header.Set("X-TC-Timestamp", ts)
	req.Host = u.Host

	resp, err := cfg.client().Do(req)
	if err != nil {
		return nil, formatNetErr("连接腾讯云 DNSPod 接口失败", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("读取腾讯云 DNSPod 响应失败")
	}
	var env struct {
		Response struct {
			Error *dnspodErrPayload `json:"Error"`
		} `json:"Response"`
	}
	if len(data) > 0 {
		_ = json.Unmarshal(data, &env)
	}
	if env.Response.Error != nil {
		return env.Response.Error, nil
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("腾讯云 DNSPod 请求失败（HTTP %d）", resp.StatusCode)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return nil, fmt.Errorf("解析腾讯云 DNSPod 响应失败")
		}
	}
	return nil, nil
}

func syncDNSPod(ctx context.Context, cfg ProviderConfig, task *Task, ip string) (providerOutcome, error) {
	if strings.TrimSpace(task.AccessKey) == "" || strings.TrimSpace(task.AccessSecret) == "" {
		return providerOutcome{}, fmt.Errorf("缺少腾讯云 SecretId 或 SecretKey")
	}
	zone, rr, err := splitDomain(task.Domain, task.Zone)
	if err != nil {
		return providerOutcome{}, err
	}
	ttl := task.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	var listResp struct {
		Response struct {
			RecordList []struct {
				RecordId uint64 `json:"RecordId"`
				Name     string `json:"Name"`
				Type     string `json:"Type"`
				Line     string `json:"Line"`
				Value    string `json:"Value"`
				TTL      int    `json:"TTL"`
			} `json:"RecordList"`
		} `json:"Response"`
	}
	apiErr, err := dnspodCall(ctx, cfg, task.AccessKey, task.AccessSecret, "DescribeRecordList", map[string]any{
		"Domain":     zone,
		"Subdomain":  rr,
		"RecordType": task.RecordType,
	}, &listResp)
	if err != nil {
		return providerOutcome{}, err
	}
	if apiErr != nil && apiErr.Code != "ResourceNotFound.NoDataOfRecord" {
		return providerOutcome{}, fmt.Errorf("腾讯云 DNSPod 错误（%s）：%s", apiErr.Code, apiErr.Message)
	}
	if apiErr == nil && len(listResp.Response.RecordList) > 0 {
		rec := listResp.Response.RecordList[0]
		if equalIP(rec.Value, ip) {
			return providerOutcome{Changed: false, Message: "腾讯云 DNSPod 记录已最新，无需更新"}, nil
		}
		line := rec.Line
		if line == "" {
			line = "默认"
		}
		apiErr, err = dnspodCall(ctx, cfg, task.AccessKey, task.AccessSecret, "ModifyRecord", map[string]any{
			"Domain":     zone,
			"RecordId":   rec.RecordId,
			"SubDomain":  rr,
			"RecordType": task.RecordType,
			"RecordLine": line,
			"Value":      ip,
			"TTL":        ttl,
		}, nil)
		if err != nil {
			return providerOutcome{}, err
		}
		if apiErr != nil {
			return providerOutcome{}, fmt.Errorf("腾讯云 DNSPod 错误（%s）：%s", apiErr.Code, apiErr.Message)
		}
		return providerOutcome{Changed: true, Message: "已更新腾讯云 DNSPod 记录"}, nil
	}
	apiErr, err = dnspodCall(ctx, cfg, task.AccessKey, task.AccessSecret, "CreateRecord", map[string]any{
		"Domain":     zone,
		"SubDomain":  rr,
		"RecordType": task.RecordType,
		"RecordLine": "默认",
		"Value":      ip,
		"TTL":        ttl,
	}, nil)
	if err != nil {
		return providerOutcome{}, err
	}
	if apiErr != nil {
		return providerOutcome{}, fmt.Errorf("腾讯云 DNSPod 错误（%s）：%s", apiErr.Code, apiErr.Message)
	}
	return providerOutcome{Changed: true, Message: "已创建腾讯云 DNSPod 记录"}, nil
}

// ---- Webhook ----

func applyTemplate(s string, ip, domain, recordType string, ttl int, urlEscape bool) string {
	val := func(v string) string {
		if urlEscape {
			return url.QueryEscape(v)
		}
		return v
	}
	r := strings.NewReplacer(
		"{ip}", val(ip),
		"{domain}", val(domain),
		"{record_type}", val(recordType),
		"{ttl}", val(strconv.Itoa(ttl)),
	)
	return r.Replace(s)
}

func sameWebhookOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if u.Scheme == "https" {
			return "443"
		}
		return "80"
	}
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func syncWebhook(ctx context.Context, cfg ProviderConfig, task *Task, ip string) (providerOutcome, error) {
	rawURL := strings.TrimSpace(task.WebhookURL)
	if rawURL == "" {
		return providerOutcome{}, fmt.Errorf("缺少 Webhook URL")
	}
	ttl := task.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	finalURL := applyTemplate(rawURL, ip, task.Domain, task.RecordType, ttl, true)
	u, err := url.Parse(finalURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return providerOutcome{}, fmt.Errorf("Webhook URL 必须是有效的 http/https 地址")
	}
	method := strings.ToUpper(strings.TrimSpace(task.WebhookMethod))
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut:
	default:
		return providerOutcome{}, fmt.Errorf("不支持的 Webhook 请求方式：%s", method)
	}

	var bodyReader io.Reader
	bodyStr := ""
	if method != http.MethodGet && strings.TrimSpace(task.WebhookBody) != "" {
		bodyStr = applyTemplate(task.WebhookBody, ip, task.Domain, task.RecordType, ttl, false)
		bodyReader = strings.NewReader(bodyStr)
	}
	req, err := http.NewRequestWithContext(ctx, method, finalURL, bodyReader)
	if err != nil {
		return providerOutcome{}, fmt.Errorf("构造 Webhook 请求失败")
	}
	hasCT := false
	for _, line := range strings.Split(task.WebhookHeaders, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = applyTemplate(strings.TrimSpace(v), ip, task.Domain, task.RecordType, ttl, false)
		if k == "" || strings.ContainsAny(k+v, "\r\n") {
			continue
		}
		lk := strings.ToLower(k)
		if lk == "host" || lk == "content-length" {
			continue
		}
		if lk == "content-type" {
			hasCT = true
		}
		req.Header.Set(k, v)
	}
	if bodyStr != "" && !hasCT {
		trim := strings.TrimSpace(bodyStr)
		if strings.HasPrefix(trim, "{") || strings.HasPrefix(trim, "[") {
			req.Header.Set("Content-Type", "application/json")
		} else {
			req.Header.Set("Content-Type", "text/plain; charset=utf-8")
		}
	}
	// Keep redirect policy local to this webhook, even with a shared HTTP client.
	client := *cfg.client()
	checkRedirect := client.CheckRedirect
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if !sameWebhookOrigin(u, next.URL) || len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		if checkRedirect != nil {
			return checkRedirect(next, via)
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return providerOutcome{}, formatNetErr("Webhook 请求失败："+maskWebhookURL(finalURL), err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := strings.TrimSpace(string(respBody))
		if len(snippet) > 120 {
			snippet = snippet[:120]
		}
		if snippet != "" {
			return providerOutcome{}, fmt.Errorf("Webhook 返回 HTTP %d：%s", resp.StatusCode, snippet)
		}
		return providerOutcome{}, fmt.Errorf("Webhook 返回 HTTP %d", resp.StatusCode)
	}
	return providerOutcome{Changed: true, Message: fmt.Sprintf("Webhook 已回调（HTTP %d）", resp.StatusCode)}, nil
}
