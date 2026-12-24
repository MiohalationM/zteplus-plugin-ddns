package applet

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func boolPtr(b bool) *bool { return &b }
func intPtr(i int) *int    { return &i }

func TestComposeIPv6(t *testing.T) {
	tests := []struct {
		name    string
		prefix  string
		suffix  string
		want    string
		wantErr bool
	}{
		{"standard suffix", "240e:3b4:1234:5600::/64", "::1a2b:3c4d:5e6f:7890", "240e:3b4:1234:5600:1a2b:3c4d:5e6f:7890", false},
		{"short suffix", "240e:3b4:1234:5600::/64", "::10", "240e:3b4:1234:5600::10", false},
		{"no leading colons", "240e:3b4:1234:5600::/64", "1a2b:3c4d:5e6f:7890", "240e:3b4:1234:5600:1a2b:3c4d:5e6f:7890", false},
		{"full ipv6 extracts low 64", "2409:8a00:abcd:1200::/64", "fe80::211:22ff:fe33:4455", "2409:8a00:abcd:1200:211:22ff:fe33:4455", false},
		{"reject empty", "240e:3b4:1234:5600::/64", "", "", true},
		{"reject all zero low 64", "240e:3b4:1234:5600::/64", "::", "", true},
		{"reject prefix mask in suffix", "240e:3b4:1234:5600::/64", "::1/64", "", true},
		{"reject private prefix", "fd00:1234::/64", "::1", "", true},
		{"reject link local prefix", "fe80::/64", "::1", "", true},
		{"reject ipv4 suffix", "240e:3b4:1234:5600::/64", "192.168.1.1", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := composeIPv6(tc.prefix, tc.suffix)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSplitDomainAndCandidateZones(t *testing.T) {
	cases := []struct {
		domain, zone, wantZone, wantRR string
	}{
		{"nas.example.com", "", "example.com", "nas"},
		{"a.b.example.com.cn", "", "example.com.cn", "a.b"},
		{"example.com", "", "example.com", "@"},
		{"home.sub.example.org", "sub.example.org", "sub.example.org", "home"},
	}
	for _, c := range cases {
		z, rr, err := splitDomain(c.domain, c.zone)
		if err != nil {
			t.Fatalf("splitDomain(%q, %q): %v", c.domain, c.zone, err)
		}
		if z != c.wantZone || rr != c.wantRR {
			t.Fatalf("splitDomain(%q, %q) = (%q, %q), want (%q, %q)", c.domain, c.zone, z, rr, c.wantZone, c.wantRR)
		}
	}
	cands := candidateZones("a.b.example.com", "")
	want := "a.b.example.com,b.example.com,example.com"
	if strings.Join(cands, ",") != want {
		t.Fatalf("candidateZones = %v, want %s", cands, want)
	}
}

func TestCloudflareProviderLifecycle(t *testing.T) {
	var (
		hasRecord bool
		storedIP  string
		proxied   bool
		putCount  int32
		postCount int32
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cf-secret-token-123456" {
			gotTok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1000,"message":"Invalid token ` + gotTok + `"}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones":
			if r.URL.Query().Get("name") == "example.com" {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone123","name":"example.com"}]}`))
			} else {
				_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
			}
		case r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones/zone123/dns_records":
			if !hasRecord {
				_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id":      "rec1",
					"type":    "AAAA",
					"name":    "nas.example.com",
					"content": storedIP,
					"ttl":     1,
					"proxied": proxied,
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/client/v4/zones/zone123/dns_records":
			atomic.AddInt32(&postCount, 1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			hasRecord = true
			storedIP = body["content"].(string)
			proxied, _ = body["proxied"].(bool)
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rec1"}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/client/v4/zones/zone123/dns_records/rec1":
			atomic.AddInt32(&putCount, 1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			storedIP = body["content"].(string)
			proxied, _ = body["proxied"].(bool)
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rec1"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	cfg := ProviderConfig{CloudflareBaseURL: ts.URL, Client: ts.Client()}
	task := &Task{
		Provider:   ProviderCloudflare,
		Domain:     "nas.example.com",
		RecordType: "AAAA",
		TTL:        1,
		Proxied:    true,
		Token:      "cf-secret-token-123456",
	}

	// 1. Create
	out, err := syncTaskWithProvider(context.Background(), cfg, task, "240e:3b4:1::10")
	if err != nil || !out.Changed || atomic.LoadInt32(&postCount) != 1 {
		t.Fatalf("create failed: out=%+v err=%v post=%d", out, err, postCount)
	}
	// 2. Unchanged (even with expanded IPv6 form)
	out, err = syncTaskWithProvider(context.Background(), cfg, task, "240e:03b4:0001:0000:0000:0000:0000:0010")
	if err != nil || out.Changed || atomic.LoadInt32(&putCount) != 0 {
		t.Fatalf("unchanged failed: out=%+v err=%v put=%d", out, err, putCount)
	}
	// 3. Update
	out, err = syncTaskWithProvider(context.Background(), cfg, task, "240e:3b4:2::10")
	if err != nil || !out.Changed || atomic.LoadInt32(&putCount) != 1 {
		t.Fatalf("update failed: out=%+v err=%v put=%d", out, err, putCount)
	}
	// 4. Error message scrubs raw token
	badTask := *task
	badTask.Token = "bad-secret-value-999"
	_, err = syncTaskWithProvider(context.Background(), cfg, &badTask, "240e:3b4:2::10")
	if err == nil || strings.Contains(err.Error(), "bad-secret-value-999") || strings.Contains(err.Error(), "cf-secret-token-123456") {
		t.Fatalf("expected scrubbed error, got: %v", err)
	}
}

func TestAliDNSProviderAndSigning(t *testing.T) {
	fixedTime := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	const secret = "ali-secret-xyz"
	var (
		hasRecord  bool
		storedIP   string
		lastAction string
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		sig := q.Get("Signature")
		params := map[string]string{}
		for k, vals := range q {
			if k == "Signature" {
				continue
			}
			params[k] = vals[0]
		}
		_, expectedSig := alidnsSign(r.Method, params, secret)
		if sig != expectedSig {
			t.Errorf("AliDNS signature mismatch: got %q want %q", sig, expectedSig)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"Code":"SignatureDoesNotMatch","Message":"bad sig"}`))
			return
		}
		// Verify canonical RFC 3986 encoding for timestamp colons.
		if !strings.Contains(r.URL.RawQuery, "Timestamp=2026-12-23T12%3A00%3A00Z") {
			t.Errorf("unexpected Timestamp encoding in %s", r.URL.RawQuery)
		}
		lastAction = q.Get("Action")
		w.Header().Set("Content-Type", "application/json")
		switch lastAction {
		case "DescribeSubDomainRecords":
			if !hasRecord {
				_, _ = w.Write([]byte(`{"DomainRecords":{"Record":[]}}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"DomainRecords": map[string]any{
					"Record": []map[string]any{{
						"RecordId": "ali-rec-1",
						"RR":       "nas",
						"Type":     "A",
						"Value":    storedIP,
						"TTL":      600,
					}},
				},
			})
		case "AddDomainRecord":
			hasRecord = true
			storedIP = q.Get("Value")
			_, _ = w.Write([]byte(`{"RecordId":"ali-rec-1"}`))
		case "UpdateDomainRecord":
			storedIP = q.Get("Value")
			_, _ = w.Write([]byte(`{"RecordId":"ali-rec-1"}`))
		}
	}))
	defer ts.Close()

	cfg := ProviderConfig{AliDNSBaseURL: ts.URL, Client: ts.Client(), Now: func() time.Time { return fixedTime }}
	task := &Task{
		Provider:     ProviderAliDNS,
		Domain:       "nas.example.com.cn",
		RecordType:   "A",
		TTL:          600,
		AccessKey:    "LTAI_TEST",
		AccessSecret: secret,
	}

	// Verify HMAC-SHA1 formula directly.
	canonical, gotSig := alidnsSign("GET", map[string]string{"A": "hello world*~", "B": "2"}, "testsecret")
	if canonical != "A=hello%20world%2A~&B=2" {
		t.Fatalf("unexpected canonical encoding: %s", canonical)
	}
	sts := "GET&%2F&" + alidnsEncode(canonical)
	mac := hmac.New(sha1.New, []byte("testsecret&"))
	_, _ = mac.Write([]byte(sts))
	if wantSig := base64.StdEncoding.EncodeToString(mac.Sum(nil)); gotSig != wantSig {
		t.Fatalf("alidnsSign mismatch: got %q want %q", gotSig, wantSig)
	}

	out, err := syncTaskWithProvider(context.Background(), cfg, task, "1.2.3.4")
	if err != nil || !out.Changed || lastAction != "AddDomainRecord" {
		t.Fatalf("ali add failed: out=%+v err=%v last=%s", out, err, lastAction)
	}
	out, err = syncTaskWithProvider(context.Background(), cfg, task, "1.2.3.4")
	if err != nil || out.Changed || lastAction != "DescribeSubDomainRecords" {
		t.Fatalf("ali unchanged failed: out=%+v err=%v last=%s", out, err, lastAction)
	}
	out, err = syncTaskWithProvider(context.Background(), cfg, task, "5.6.7.8")
	if err != nil || !out.Changed || lastAction != "UpdateDomainRecord" {
		t.Fatalf("ali update failed: out=%+v err=%v last=%s", out, err, lastAction)
	}
}

func TestDNSPodProviderAndTC3Signing(t *testing.T) {
	fixedTime := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	const secretID = "AKID_DEMO"
	const secretKey = "SECRET_DEMO_KEY"
	var (
		hasRecord bool
		storedIP  string
		actions   []string
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		action := r.Header.Get("X-TC-Action")
		actions = append(actions, action)

		wantAuth, wantTS := tc3Sign(secretID, secretKey, "dnspod", r.Host, action, body, fixedTime)
		if r.Header.Get("Authorization") != wantAuth || r.Header.Get("X-TC-Timestamp") != wantTS {
			t.Errorf("TC3 auth mismatch for %s", action)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-TC-Version") != "2021-03-23" {
			t.Errorf("unexpected X-TC-Version: %s", r.Header.Get("X-TC-Version"))
		}
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		w.Header().Set("Content-Type", "application/json")
		switch action {
		case "DescribeRecordList":
			if !hasRecord {
				_, _ = w.Write([]byte(`{"Response":{"Error":{"Code":"ResourceNotFound.NoDataOfRecord","Message":"no records"}}}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"RecordList": []map[string]any{{
						"RecordId": 42,
						"Name":     "nas",
						"Type":     "AAAA",
						"Line":     "默认",
						"Value":    storedIP,
						"TTL":      600,
					}},
				},
			})
		case "CreateRecord":
			hasRecord = true
			storedIP = req["Value"].(string)
			_, _ = w.Write([]byte(`{"Response":{"RecordId":42}}`))
		case "ModifyRecord":
			storedIP = req["Value"].(string)
			_, _ = w.Write([]byte(`{"Response":{"RecordId":42}}`))
		}
	}))
	defer ts.Close()

	// Cross-check TC3 signature vector independently.
	payload := []byte(`{"Domain":"example.com"}`)
	auth, _ := tc3Sign("id", "key", "dnspod", "dnspod.tencentcloudapi.com", "DescribeRecordList", payload, fixedTime)
	hPayload := sha256.Sum256(payload)
	canonReq := "POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:dnspod.tencentcloudapi.com\nx-tc-action:describerecordlist\n\ncontent-type;host;x-tc-action\n" + hex.EncodeToString(hPayload[:])
	hCanon := sha256.Sum256([]byte(canonReq))
	sts := "TC3-HMAC-SHA256\n1798027200\n2026-12-23/dnspod/tc3_request\n" + hex.EncodeToString(hCanon[:])
	k1 := hmacSHA256([]byte("TC3key"), []byte("2026-12-23"))
	k2 := hmacSHA256(k1, []byte("dnspod"))
	k3 := hmacSHA256(k2, []byte("tc3_request"))
	wantSig := hex.EncodeToString(hmacSHA256(k3, []byte(sts)))
	if !strings.Contains(auth, "Signature="+wantSig) {
		t.Fatalf("independent TC3 check failed: got %s want sig %s", auth, wantSig)
	}

	cfg := ProviderConfig{DNSPodBaseURL: ts.URL, Client: ts.Client(), Now: func() time.Time { return fixedTime }}
	task := &Task{
		Provider:     ProviderDNSPod,
		Domain:       "nas.example.com",
		RecordType:   "AAAA",
		TTL:          600,
		AccessKey:    secretID,
		AccessSecret: secretKey,
	}

	if out, err := syncTaskWithProvider(context.Background(), cfg, task, "2409:8a00::1"); err != nil || !out.Changed {
		t.Fatalf("dnspod create failed: out=%+v err=%v", out, err)
	}
	if out, err := syncTaskWithProvider(context.Background(), cfg, task, "2409:8a00::1"); err != nil || out.Changed {
		t.Fatalf("dnspod unchanged failed: out=%+v err=%v", out, err)
	}
	if out, err := syncTaskWithProvider(context.Background(), cfg, task, "2409:8a00::2"); err != nil || !out.Changed {
		t.Fatalf("dnspod modify failed: out=%+v err=%v", out, err)
	}
	if got := strings.Join(actions, ","); got != "DescribeRecordList,CreateRecord,DescribeRecordList,DescribeRecordList,ModifyRecord" {
		t.Fatalf("unexpected DNSPod action sequence: %s", got)
	}
}

func TestWebhookTemplatingHeadersAndMasking(t *testing.T) {
	var (
		gotQuery  string
		gotBody   string
		gotHeader string
		gotCT     string
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		gotHeader = r.Header.Get("X-Hook-Secret")
		gotCT = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	task := &Task{
		Provider:       ProviderWebhook,
		Domain:         "nas.example.com",
		RecordType:     "AAAA",
		TTL:            300,
		WebhookURL:     ts.URL + "/hook?secret=topsecret123&ip={ip}&d={domain}&t={record_type}&ttl={ttl}",
		WebhookMethod:  "POST",
		WebhookHeaders: "X-Hook-Secret: header-val-secret\nHost: evil.example\n",
		WebhookBody:    `{"domain":"{domain}","ip":"{ip}","type":"{record_type}","ttl":{ttl}}`,
	}

	out, err := syncTaskWithProvider(context.Background(), ProviderConfig{Client: ts.Client()}, task, "240e:3b4::5")
	if err != nil || !out.Changed {
		t.Fatalf("webhook failed: out=%+v err=%v", out, err)
	}
	if !strings.Contains(gotQuery, "ip=240e%3A3b4%3A%3A5") || !strings.Contains(gotQuery, "d=nas.example.com") {
		t.Fatalf("unexpected webhook query: %s", gotQuery)
	}
	if gotBody != `{"domain":"nas.example.com","ip":"240e:3b4::5","type":"AAAA","ttl":300}` {
		t.Fatalf("unexpected webhook body: %s", gotBody)
	}
	if gotHeader != "header-val-secret" || gotCT != "application/json" {
		t.Fatalf("unexpected headers: X-Hook-Secret=%q Content-Type=%q", gotHeader, gotCT)
	}
	masked := maskWebhookURL(task.WebhookURL)
	if strings.Contains(masked, "topsecret123") || !strings.Contains(masked, "secret=***") {
		t.Fatalf("webhook URL not properly masked: %s", masked)
	}
}

func TestStoreSecretsFlashGuardAndZeroWear(t *testing.T) {
	dir := t.TempDir()
	var cfCalls int32
	cfServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&cfCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones/z1/dns_records":
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		case r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"r1"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cfServer.Close()

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	snap := netSnapshot{
		listInterfaces: func() ([]InterfaceInfo, error) {
			return []InterfaceInfo{{
				Name:         "br0",
				Up:           true,
				IPv4:         []string{"123.123.123.123"},
				IPv6:         []string{"240e:3b4:1111:2200::1"},
				IPv6Prefixes: []string{"240e:3b4:1111:2200::/64"},
			}}, nil
		},
	}
	store, err := newStore(dir, ProviderConfig{
		CloudflareBaseURL: cfServer.URL,
		Client:            cfServer.Client(),
		Now:               func() time.Time { return now },
	}, snap)
	if err != nil {
		t.Fatalf("newStore: %v", err)
	}

	// Flash floor guard: refuse write when free space < 2.5 MiB + 64 KiB.
	store.freeSpaceFn = func(string) (uint64, error) { return minFlashFreeBytes - 1, nil }
	_, err = store.CreateTask(TaskInput{
		Provider:   ProviderCloudflare,
		Domain:     "nas.example.com",
		RecordType: "AAAA",
		IPSource:   IPSourceIPv6Pfx,
		IPv6Suffix: "::abcd",
		ZoneID:     "z1",
		Token:      "cf-super-secret-token",
	})
	if err == nil {
		t.Fatal("expected low-storage error when free space below 2.5 MiB")
	}

	// Restore sufficient space and create task.
	store.freeSpaceFn = func(string) (uint64, error) { return 10 << 20, nil }
	tv, err := store.CreateTask(TaskInput{
		Provider:   ProviderCloudflare,
		Domain:     "nas.example.com",
		RecordType: "AAAA",
		IPSource:   IPSourceIPv6Pfx,
		IPv6Suffix: "::abcd",
		ZoneID:     "z1",
		Token:      "cf-super-secret-token",
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if !tv.TokenSet || strings.Contains(tv.TokenMasked, "super-secret") {
		t.Fatalf("token not masked on CreateTask view: %+v", tv)
	}

	// Verify state.json mode is 0600.
	fi, err := os.Stat(filepath.Join(dir, "state.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state.json mode = %v, err=%v (want 0600)", fi.Mode().Perm(), err)
	}

	// Update task with empty token -> must preserve secret.
	tv2, err := store.UpdateTask(tv.ID, TaskInput{
		Name:       "家里 NAS",
		Provider:   ProviderCloudflare,
		Domain:     "nas.example.com",
		RecordType: "AAAA",
		IPSource:   IPSourceIPv6Pfx,
		IPv6Suffix: "::abcd",
		ZoneID:     "z1",
		Token:      "",
		Enabled:    boolPtr(true),
		TTL:        intPtr(1),
	})
	if err != nil || !tv2.TokenSet || tv2.TokenMasked != tv.TokenMasked {
		t.Fatalf("expected secret preserved on update: %+v err=%v", tv2, err)
	}

	// First scheduled sync updates Cloudflare and writes state.json.
	res, err := store.Sync(context.Background(), "", false)
	if err != nil || len(res) != 1 || res[0].Status != StatusUpdated || res[0].NewIP != "240e:3b4:1111:2200::abcd" {
		t.Fatalf("first sync failed: %+v err=%v", res, err)
	}
	callsAfterFirst := atomic.LoadInt32(&cfCalls)
	statePath := filepath.Join(dir, "state.json")
	rawBefore, _ := os.ReadFile(statePath)
	oldTime := now.Add(-10 * time.Second)
	_ = os.Chtimes(statePath, oldTime, oldTime)
	fiBefore, _ := os.Stat(statePath)

	// Second scheduled sync with unchanged IP -> must NOT call provider or rewrite state.json.
	now = now.Add(5 * time.Minute)
	res2, err := store.Sync(context.Background(), "", false)
	if err != nil || len(res2) != 1 || atomic.LoadInt32(&cfCalls) != callsAfterFirst {
		t.Fatalf("expected unchanged scheduled skip: res=%+v calls=%d/%d err=%v", res2, cfCalls, callsAfterFirst, err)
	}
	fiAfter, _ := os.Stat(statePath)
	rawAfter, _ := os.ReadFile(statePath)
	if !fiAfter.ModTime().Equal(fiBefore.ModTime()) || !bytes.Equal(rawBefore, rawAfter) {
		t.Fatalf("state.json was rewritten on unchanged scheduled tick")
	}

	// Ensure HTTP API never returns raw token.
	app := newAppServer(store, fstestWebFS(t))
	req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "cf-super-secret-token") {
		t.Fatalf("GET /api/tasks leaked secret or failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Preview endpoint works.
	preq := httptest.NewRequest(http.MethodPost, "/api/preview-ip", strings.NewReader(`{"record_type":"AAAA","ip_source":"ipv6_prefix_suffix","iface":"auto","ipv6_suffix":"::99"}`))
	prec := httptest.NewRecorder()
	app.ServeHTTP(prec, preq)
	if prec.Code != http.StatusOK || !strings.Contains(prec.Body.String(), "240e:3b4:1111:2200::99") {
		t.Fatalf("preview failed: code=%d body=%s", prec.Code, prec.Body.String())
	}
}

func TestResolveIPFromURL(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v4":
			_, _ = w.Write([]byte("123.45.67.89\n"))
		case "/private":
			_, _ = w.Write([]byte("192.168.1.10\n"))
		case "/fakeip":
			_, _ = w.Write([]byte("198.18.0.1\n"))
		case "/v6":
			_, _ = w.Write([]byte("240e:3b4:1234::1\n"))
		}
	}))
	defer ts.Close()

	if ip, _, err := resolveIPFromURL(context.Background(), ts.Client(), "A", ts.URL+"/v4"); err != nil || ip != "123.45.67.89" {
		t.Fatalf("v4 failed: %q %v", ip, err)
	}
	if _, _, err := resolveIPFromURL(context.Background(), ts.Client(), "A", ts.URL+"/private"); err == nil {
		t.Fatal("expected private IPv4 rejected")
	}
	if _, _, err := resolveIPFromURL(context.Background(), ts.Client(), "A", ts.URL+"/fakeip"); err == nil {
		t.Fatal("expected 198.18.0.0/15 fake IP rejected")
	}
	if ip, _, err := resolveIPFromURL(context.Background(), ts.Client(), "AAAA", ts.URL+"/v6"); err != nil || ip != "240e:3b4:1234::1" {
		t.Fatalf("v6 failed: %q %v", ip, err)
	}
}

func TestErrorBackoffAfterConsecutiveFailures(t *testing.T) {
	var hits int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer ts.Close()

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	snap := netSnapshot{listInterfaces: func() ([]InterfaceInfo, error) {
		return []InterfaceInfo{{Name: "ppp0", Up: true, IPv4: []string{"1.2.3.4"}}}, nil
	}}
	store, err := newStore(t.TempDir(), ProviderConfig{Client: ts.Client(), Now: func() time.Time { return now }}, snap)
	if err != nil {
		t.Fatal(err)
	}
	store.freeSpaceFn = func(string) (uint64, error) { return 10 << 20, nil }
	_, err = store.CreateTask(TaskInput{
		Provider:   ProviderWebhook,
		Domain:     "nas.example.com",
		RecordType: "A",
		IPSource:   IPSourceInterface,
		WebhookURL: ts.URL + "/fail",
	})
	if err != nil {
		t.Fatal(err)
	}

	// First two failures trigger 15-minute backoff.
	_, _ = store.Sync(context.Background(), "", false)
	_, _ = store.Sync(context.Background(), "", false)
	if atomic.LoadInt32(&hits) != 2 {
		t.Fatalf("expected 2 hits, got %d", hits)
	}
	// Scheduled sync inside backoff window must skip.
	now = now.Add(5 * time.Minute)
	_, _ = store.Sync(context.Background(), "", false)
	if atomic.LoadInt32(&hits) != 2 {
		t.Fatalf("expected backoff skip, got %d hits", hits)
	}
	// Manual sync bypasses backoff.
	_, _ = store.Sync(context.Background(), "", true)
	if atomic.LoadInt32(&hits) != 3 {
		t.Fatalf("expected manual sync to bypass backoff, got %d hits", hits)
	}
}

func fstestWebFS(t *testing.T) fs.FS {
	t.Helper()
	sub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

func TestEmbeddedWebCSPAndNoExternalURLs(t *testing.T) {
	var _ embed.FS = embeddedWeb
	sub := fstestWebFS(t)
	htmlBytes, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	html := string(htmlBytes)

	// No inline <script> bodies (every <script> tag must carry src="...").
	scriptTagRE := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	for _, m := range scriptTagRE.FindAllStringSubmatch(html, -1) {
		attrs, body := m[1], strings.TrimSpace(m[2])
		if !strings.Contains(attrs, "src=") {
			t.Fatalf("inline <script> without src violates CSP: %s", m[0])
		}
		if body != "" {
			t.Fatalf("script tag must not have inline body: %s", m[0])
		}
	}
	// No inline on*= event handlers.
	onAttrRE := regexp.MustCompile(`(?i)\bon[a-z]+\s*=`)
	if loc := onAttrRE.FindString(html); loc != "" {
		t.Fatalf("inline event handler %q violates CSP", loc)
	}
	// Verify SDK references and zero external resource URLs.
	for _, reqRef := range []string{`/api/v1/rpkg-sdk/theme.css`, `/api/v1/rpkg-sdk/bridge.js`, `style.css`, `app.js`} {
		if !strings.Contains(html, reqRef) {
			t.Fatalf("index.html missing required reference %q", reqRef)
		}
	}
	extRefRE := regexp.MustCompile(`(?i)(src|href)\s*=\s*["']https?://`)
	if loc := extRefRE.FindString(html); loc != "" {
		t.Fatalf("external URL forbidden in index.html: %s", loc)
	}
	cssBytes, err := fs.ReadFile(sub, "style.css")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(cssBytes)), "http://") || strings.Contains(strings.ToLower(string(cssBytes)), "https://") {
		t.Fatal("external URL forbidden in style.css")
	}
	jsBytes, err := fs.ReadFile(sub, "app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	if strings.Contains(js, "sdk.api('/api/") || strings.Contains(js, "apiRequest('/api/") {
		t.Fatal("plugin JS must NOT pass leading-slash /api/... to SDK api()")
	}
	// Strip placeholder example strings before checking there are no loaded external URLs.
	jsNoPlaceholders := regexp.MustCompile(`placeholder\s*=\s*['"][^'"]*['"]`).ReplaceAllString(js, "")
	if strings.Contains(strings.ToLower(jsNoPlaceholders), "http://") || strings.Contains(strings.ToLower(jsNoPlaceholders), "https://") {
		t.Fatal("external URL forbidden in app.js")
	}
}
