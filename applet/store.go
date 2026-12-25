package applet

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	errNotFound   = errors.New("任务不存在")
	errLowStorage = errors.New("剩余存储空间低于安全底线（需保留 2.5 MiB 并预留原子写入空间），已拒绝写入闪存")
)

type taskRuntime struct {
	backoffUntil time.Time
}

const (
	wanSignalNone uint8 = iota
	wanSignalUp
	wanSignalDown
)

// Store owns persistent state.json (0600), RAM history, and task synchronization.
type Store struct {
	mu          sync.Mutex
	dir         string
	path        string
	state       State
	history     []HistoryEntry
	runtime     map[string]*taskRuntime
	nextSyncAt  time.Time
	freeSpaceFn func(dir string) (uint64, error)
	providers   ProviderConfig
	netSnap     netSnapshot
	notifier    *hostNotifier
	summary     *summaryReporter
	wanCh       chan struct{}
	wanSignal   uint8
	wanDebounce time.Duration
	initDelay   time.Duration
}

func defaultFreeSpace(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, errors.New("invalid filesystem block size")
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

func newStore(dir string, providers ProviderConfig, snap netSnapshot) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		dir:         dir,
		path:        filepath.Join(dir, "state.json"),
		state:       State{IntervalMinutes: defaultIntervalMin, Tasks: []Task{}},
		history:     []HistoryEntry{},
		runtime:     map[string]*taskRuntime{},
		freeSpaceFn: defaultFreeSpace,
		providers:   providers,
		netSnap:     snap,
		notifier:    newHostNotifierFromEnv(),
		wanCh:       make(chan struct{}, 1),
		wanDebounce: defaultWANDebounce,
		initDelay:   3 * time.Second,
	}
	s.summary = newSummaryReporterFromEnv(s.buildSummary)
	if err := s.load(); err != nil {
		return nil, err
	}
	s.nextSyncAt = s.now().Add(time.Duration(s.state.IntervalMinutes) * time.Minute)
	return s, nil
}

func (s *Store) now() time.Time {
	return s.providers.now()
}

func (s *Store) load() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("解析 state.json 失败：%w", err)
	}
	if st.IntervalMinutes < minIntervalMin || st.IntervalMinutes > maxIntervalMin {
		st.IntervalMinutes = defaultIntervalMin
	}
	if st.Tasks == nil {
		st.Tasks = []Task{}
	}
	s.state = st
	return nil
}

func (s *Store) saveLocked() error {
	// Even unrelated configuration writes must not persist transient error details.
	snapshot := s.state
	snapshot.Tasks = slices.Clone(s.state.Tasks)
	for i := range snapshot.Tasks {
		if t := &snapshot.Tasks[i]; t.LastStatus == StatusError {
			t.LastMessage, t.LastSyncAt = "", ""
		}
	}
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if s.freeSpaceFn != nil {
		free, err := s.freeSpaceFn(s.dir)
		if err != nil {
			return fmt.Errorf("检查可用存储空间失败：%w", err)
		}
		if free < minFlashFreeBytes+max(flashSafetyMargin, uint64(len(data))+16*1024) {
			return errLowStorage
		}
	}
	tmp, err := os.CreateTemp(s.dir, ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func genTaskID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "ddns-" + hex.EncodeToString(b[:])
}

func validateAndBuildTask(in TaskInput, existing *Task) (Task, error) {
	var t Task
	if existing != nil {
		t = *existing
	} else {
		t.ID = genTaskID()
		t.Revision = 1
		t.Enabled = true
		t.TTL = defaultTTL
		t.LastStatus = StatusIdle
	}
	t.Name = strings.TrimSpace(in.Name)
	if len([]rune(t.Name)) > 48 {
		return Task{}, fmt.Errorf("名称长度不能超过 48 个字符")
	}
	if in.Enabled != nil {
		t.Enabled = *in.Enabled
	}
	t.Provider = strings.ToLower(strings.TrimSpace(in.Provider))
	switch t.Provider {
	case ProviderCloudflare, ProviderAliDNS, ProviderDNSPod, ProviderWebhook:
	default:
		return Task{}, fmt.Errorf("不支持的服务商：%s", t.Provider)
	}

	domain, err := normalizeDomain(in.Domain)
	if err != nil {
		return Task{}, err
	}
	t.Domain = domain
	t.Zone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Zone), "."))
	t.ZoneID = strings.TrimSpace(in.ZoneID)
	if t.Provider == ProviderAliDNS || t.Provider == ProviderDNSPod {
		if _, _, err := splitDomain(t.Domain, t.Zone); err != nil {
			return Task{}, err
		}
	}

	t.RecordType = strings.ToUpper(strings.TrimSpace(in.RecordType))
	if t.RecordType == "" {
		t.RecordType = "AAAA"
	}
	if t.RecordType != "A" && t.RecordType != "AAAA" {
		return Task{}, fmt.Errorf("记录类型仅支持 A 或 AAAA")
	}
	if in.TTL != nil {
		if *in.TTL < 0 || *in.TTL > 86400 {
			return Task{}, fmt.Errorf("TTL 范围应为 0..86400")
		}
		t.TTL = *in.TTL
	}
	if t.Provider == ProviderCloudflare {
		if t.TTL == 0 {
			t.TTL = 1
		}
		if in.Proxied != nil {
			t.Proxied = *in.Proxied
		}
	} else {
		t.Proxied = false
		if t.TTL == 0 {
			t.TTL = defaultTTL
		}
	}

	t.IPSource = strings.TrimSpace(in.IPSource)
	if t.IPSource == "" {
		t.IPSource = IPSourceInterface
	}
	switch t.IPSource {
	case IPSourceInterface:
		t.Iface = strings.TrimSpace(in.Iface)
		if t.Iface == "" {
			t.Iface = "auto"
		}
		t.IPv6Suffix = ""
		t.IPURL = ""
	case IPSourceIPv6Pfx:
		if t.RecordType != "AAAA" {
			return Task{}, fmt.Errorf("IPv6 动态前缀拼接仅适用于 AAAA 记录")
		}
		t.Iface = strings.TrimSpace(in.Iface)
		if t.Iface == "" {
			t.Iface = "auto"
		}
		t.IPv6Suffix = strings.TrimSpace(in.IPv6Suffix)
		if t.IPv6Suffix == "" {
			return Task{}, fmt.Errorf("请填写内网设备 IPv6 后缀")
		}
		// Validate suffix format syntactically with a dummy global prefix.
		if _, err := composeIPv6("2001:4860:4860::/64", t.IPv6Suffix); err != nil {
			return Task{}, err
		}
		t.IPURL = ""
	case IPSourceURL:
		t.IPURL = strings.TrimSpace(in.IPURL)
		if t.IPURL != "" {
			u, err := url.Parse(t.IPURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return Task{}, fmt.Errorf("探测 URL 必须是有效的 http/https 地址")
			}
		}
		t.Iface = ""
		t.IPv6Suffix = ""
	default:
		return Task{}, fmt.Errorf("不支持的 IP 获取方式：%s", t.IPSource)
	}

	// Preserve existing secrets when omitted/empty on update; clear stale secrets if provider switched.
	if existing != nil && existing.Provider != t.Provider {
		t.Token = ""
		t.AccessKey = ""
		t.AccessSecret = ""
		t.ZoneID = ""
		t.WebhookURL = ""
		t.WebhookMethod = ""
		t.WebhookBody = ""
		t.WebhookHeaders = ""
	}
	if v := strings.TrimSpace(in.Token); v != "" {
		t.Token = v
	}
	if v := strings.TrimSpace(in.AccessKey); v != "" {
		t.AccessKey = v
	} else if existing != nil && existing.Provider == t.Provider && (t.Provider == ProviderAliDNS || t.Provider == ProviderDNSPod) {
		t.AccessKey = existing.AccessKey
	}
	if v := strings.TrimSpace(in.AccessSecret); v != "" {
		t.AccessSecret = v
	}
	if v := strings.TrimSpace(in.WebhookURL); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return Task{}, fmt.Errorf("Webhook URL 必须是有效的 http/https 地址")
		}
		if old, err := url.Parse(t.WebhookURL); err != nil || !sameWebhookOrigin(old, u) {
			t.WebhookHeaders = ""
		}
		t.WebhookURL = v
	}
	if strings.TrimSpace(in.WebhookMethod) != "" {
		m := strings.ToUpper(strings.TrimSpace(in.WebhookMethod))
		if m != "GET" && m != "POST" && m != "PUT" {
			return Task{}, fmt.Errorf("Webhook 请求方式仅支持 GET / POST / PUT")
		}
		t.WebhookMethod = m
	} else if t.WebhookMethod == "" {
		t.WebhookMethod = "GET"
	}
	if in.WebhookBody != "" || existing == nil {
		t.WebhookBody = in.WebhookBody
	}
	if strings.TrimSpace(in.WebhookHeaders) != "" {
		t.WebhookHeaders = in.WebhookHeaders
	}

	// Provider-specific required secret checks.
	switch t.Provider {
	case ProviderCloudflare:
		if t.Token == "" {
			return Task{}, fmt.Errorf("请填写 Cloudflare API Token")
		}
	case ProviderAliDNS:
		if t.AccessKey == "" || t.AccessSecret == "" {
			return Task{}, fmt.Errorf("请填写阿里云 AccessKey ID 与 AccessKey Secret")
		}
	case ProviderDNSPod:
		if t.AccessKey == "" || t.AccessSecret == "" {
			return Task{}, fmt.Errorf("请填写腾讯云 SecretId 与 SecretKey")
		}
	case ProviderWebhook:
		if t.WebhookURL == "" {
			return Task{}, fmt.Errorf("请填写 Webhook URL")
		}
	}
	return t, nil
}

func (s *Store) Status() StatusResponse {
	ifaces, err := s.netSnap.listInterfaces()
	if err != nil {
		ifaces = []InterfaceInfo{}
	}
	pubV4, v6Prefix := summarizeInterfaces(ifaces)

	s.mu.Lock()
	defer s.mu.Unlock()
	enabled, updated, errored := 0, 0, 0
	for _, t := range s.state.Tasks {
		if t.Enabled {
			enabled++
		}
		switch t.LastStatus {
		case StatusUpdated, StatusUnchanged:
			if t.Enabled {
				updated++
			}
		case StatusError:
			if t.Enabled {
				errored++
			}
		}
	}
	nextIn := int(time.Until(s.nextSyncAt).Seconds())
	if s.providers.Now != nil {
		nextIn = int(s.nextSyncAt.Sub(s.now()).Seconds())
	}
	if nextIn < 0 {
		nextIn = 0
	}
	return StatusResponse{
		IntervalMinutes: s.state.IntervalMinutes,
		TaskCount:       len(s.state.Tasks),
		EnabledCount:    enabled,
		UpdatedCount:    updated,
		ErrorCount:      errored,
		Interfaces:      ifaces,
		PublicIPv4:      pubV4,
		IPv6Prefix:      v6Prefix,
		NextSyncInS:     nextIn,
	}
}

func (s *Store) ListTasks() []TaskView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]TaskView, 0, len(s.state.Tasks))
	for _, t := range s.state.Tasks {
		out = append(out, redactTask(t))
	}
	return out
}

func (s *Store) buildSummary() summaryPayload {
	s.mu.Lock()
	enabled, synced, errored := 0, 0, 0
	lastStatus := StatusIdle
	var latestAt string
	for _, t := range s.state.Tasks {
		if !t.Enabled {
			continue
		}
		enabled++
		switch t.LastStatus {
		case StatusUpdated, StatusUnchanged:
			synced++
		case StatusError:
			errored++
		}
		if t.LastSyncAt != "" && t.LastSyncAt >= latestAt {
			latestAt = t.LastSyncAt
			lastStatus = t.LastStatus
		}
	}
	interval := s.state.IntervalMinutes
	s.mu.Unlock()

	metrics := map[string]string{
		"enabled":    strconv.Itoa(enabled),
		"synced":     strconv.Itoa(synced),
		"errors":     strconv.Itoa(errored),
		"status":     lastStatus,
		"interval_m": strconv.Itoa(interval),
	}
	var text string
	switch {
	case enabled == 0:
		text = "空闲（无已启用 DDNS 任务）"
	case errored > 0:
		text = fmt.Sprintf("已启用 %d 项 · 已同步 %d · 失败 %d", enabled, synced, errored)
	default:
		text = fmt.Sprintf("已启用 %d 项 · 已同步 %d · 状态 %s", enabled, synced, lastStatus)
	}
	return summaryPayload{Text: text, Metrics: metrics}
}

func (s *Store) CreateTask(in TaskInput) (TaskView, error) {
	t, err := validateAndBuildTask(in, nil)
	if err != nil {
		return TaskView{}, err
	}
	s.mu.Lock()
	prev := append([]Task(nil), s.state.Tasks...)
	s.state.Tasks = append(s.state.Tasks, t)
	if err := s.saveLocked(); err != nil {
		s.state.Tasks = prev
		s.mu.Unlock()
		return TaskView{}, err
	}
	view := redactTask(t)
	s.mu.Unlock()
	s.summary.trigger()
	return view, nil
}

func (s *Store) UpdateTask(id string, in TaskInput) (TaskView, error) {
	s.mu.Lock()
	idx := -1
	for i := range s.state.Tasks {
		if s.state.Tasks[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return TaskView{}, errNotFound
	}
	old := s.state.Tasks[idx]
	updated, err := validateAndBuildTask(in, &old)
	if err != nil {
		s.mu.Unlock()
		return TaskView{}, err
	}
	// The builder copies runtime fields from old. Only a display name change
	// can leave the synchronization target and its successful result intact.
	previous := old
	previous.Name = updated.Name
	if updated != previous {
		updated.Revision++
		updated.LastIP, updated.LastSyncAt, updated.LastMessage = "", "", ""
		updated.LastStatus, updated.ConsecutiveFails = StatusIdle, 0
	}
	s.state.Tasks[idx] = updated
	if err := s.saveLocked(); err != nil {
		s.state.Tasks[idx] = old
		s.mu.Unlock()
		return TaskView{}, err
	}
	if updated.Revision != old.Revision {
		delete(s.runtime, id)
		if updated.Enabled {
			s.nextSyncAt = s.now()
		}
	}
	view := redactTask(updated)
	s.mu.Unlock()
	s.summary.trigger()
	return view, nil
}

func (s *Store) DeleteTask(id string) error {
	s.mu.Lock()
	idx := -1
	for i := range s.state.Tasks {
		if s.state.Tasks[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return errNotFound
	}
	prev := append([]Task(nil), s.state.Tasks...)
	s.state.Tasks = append(s.state.Tasks[:idx], s.state.Tasks[idx+1:]...)
	if err := s.saveLocked(); err != nil {
		s.state.Tasks = prev
		s.mu.Unlock()
		return err
	}
	delete(s.runtime, id)
	s.mu.Unlock()
	s.summary.trigger()
	return nil
}

func (s *Store) SetInterval(minutes int) (int, error) {
	if minutes < minIntervalMin || minutes > maxIntervalMin {
		return 0, fmt.Errorf("检测周期范围应为 %d..%d 分钟", minIntervalMin, maxIntervalMin)
	}
	s.mu.Lock()
	old := s.state.IntervalMinutes
	s.state.IntervalMinutes = minutes
	if err := s.saveLocked(); err != nil {
		s.state.IntervalMinutes = old
		s.mu.Unlock()
		return 0, err
	}
	s.nextSyncAt = s.now().Add(time.Duration(minutes) * time.Minute)
	s.mu.Unlock()
	s.summary.trigger()
	return minutes, nil
}

func (s *Store) History() []HistoryEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]HistoryEntry, len(s.history))
	copy(out, s.history)
	return out
}

func (s *Store) appendHistoryLocked(entry HistoryEntry) {
	s.history = append([]HistoryEntry{entry}, s.history...)
	if len(s.history) > maxHistoryEntries {
		s.history = s.history[:maxHistoryEntries]
	}
}

func (s *Store) Sync(ctx context.Context, targetID string, manual bool) ([]SyncResult, error) {
	s.mu.Lock()
	var targets []Task
	now := s.now()
	found := false
	for _, t := range s.state.Tasks {
		if targetID != "" {
			if t.ID != targetID {
				continue
			}
			found = true
			targets = append(targets, t)
			break
		}
		if !t.Enabled {
			continue
		}
		if !manual {
			if rt := s.runtime[t.ID]; rt != nil && now.Before(rt.backoffUntil) {
				continue
			}
		}
		targets = append(targets, t)
	}
	if !manual {
		s.nextSyncAt = now.Add(time.Duration(s.state.IntervalMinutes) * time.Minute)
	}
	s.mu.Unlock()

	if targetID != "" && !found {
		return nil, errNotFound
	}
	results := make([]SyncResult, 0, len(targets))
	for i := range targets {
		res := s.syncOne(ctx, targets[i], manual)
		results = append(results, res)
	}
	return results, nil
}

func (s *Store) syncOne(ctx context.Context, task Task, manual bool) SyncResult {
	now := s.now()
	nowStr := now.UTC().Format(time.RFC3339)
	oldIP := task.LastIP

	ip, srcDetail, err := resolveTaskIP(ctx, s.providers.client(), s.netSnap, task.RecordType, task.IPSource, task.Iface, task.IPv6Suffix, task.IPURL)
	if err != nil {
		msg := scrubSecrets(err.Error(), &task)
		return s.commitResult(task, oldIP, "", StatusError, msg, now, nowStr, manual)
	}

	// Scheduled fast path: if IP is unchanged and task was already synced successfully,
	// skip remote API call and avoid rewriting state.json (zero flash wear).
	if !manual && oldIP != "" && equalIP(oldIP, ip) && (task.LastStatus == StatusUpdated || task.LastStatus == StatusUnchanged) {
		return SyncResult{
			TaskID:  task.ID,
			Domain:  task.Domain,
			OldIP:   oldIP,
			NewIP:   ip,
			Status:  task.LastStatus,
			Message: "IP 未变化，已跳过写入",
		}
	}

	outcome, err := syncTaskWithProvider(ctx, s.providers, &task, ip)
	if err != nil {
		msg := scrubSecrets(err.Error(), &task)
		return s.commitResult(task, oldIP, ip, StatusError, msg, now, nowStr, manual)
	}
	status := StatusUnchanged
	if outcome.Changed {
		status = StatusUpdated
	}
	msg := outcome.Message
	if srcDetail != "" && msg != "" {
		msg = msg + "（" + srcDetail + "）"
	}
	return s.commitResult(task, oldIP, ip, status, msg, now, nowStr, manual)
}

func (s *Store) commitResult(task Task, oldIP, newIP, status, msg string, now time.Time, nowStr string, manual bool) SyncResult {
	msg = scrubSecrets(msg, &task)
	s.mu.Lock()

	idx := -1
	for i := range s.state.Tasks {
		if s.state.Tasks[i].ID == task.ID {
			idx = i
			break
		}
	}
	if idx < 0 || s.state.Tasks[idx].Revision != task.Revision {
		s.mu.Unlock()
		return SyncResult{TaskID: task.ID, Domain: task.Domain, Status: StatusError, Message: "任务已修改或删除，已忽略本次同步结果"}
	}

	cur := s.state.Tasks[idx]
	prevIP, prevStatus, prevMsg := cur.LastIP, cur.LastStatus, cur.LastMessage

	rt := s.runtime[task.ID]
	if rt == nil {
		rt = &taskRuntime{}
		s.runtime[task.ID] = rt
	}
	if status == StatusError {
		cur.ConsecutiveFails++
		if cur.ConsecutiveFails >= 2 {
			rt.backoffUntil = now.Add(errorBackoff)
		}
	} else {
		cur.ConsecutiveFails = 0
		rt.backoffUntil = time.Time{}
	}

	// Persist the transition to error once, regardless of subsequent IP,
	// message or retry changes. LastIP is always the last confirmed address.
	shouldPersist := prevStatus != status
	if status != StatusError {
		if newIP != "" {
			shouldPersist = shouldPersist || !equalIP(prevIP, newIP)
			cur.LastIP = newIP
		}
		shouldPersist = shouldPersist || manual || prevMsg != msg
	}
	cur.LastStatus, cur.LastMessage, cur.LastSyncAt = status, msg, nowStr

	s.state.Tasks[idx] = cur
	s.appendHistoryLocked(HistoryEntry{
		Time:       nowStr,
		TaskID:     task.ID,
		Domain:     task.Domain,
		RecordType: task.RecordType,
		Provider:   task.Provider,
		OldIP:      oldIP,
		NewIP:      newIP,
		Status:     status,
		Message:    msg,
	})

	if shouldPersist {
		if err := s.saveLocked(); err != nil {
			log.Printf("ddns: persist state failed for %s: %v", task.Domain, scrubSecrets(err.Error(), &task))
		}
	} else if status == StatusError {
		log.Printf("ddns: sync error for %s (%d): %s", task.Domain, cur.ConsecutiveFails, msg)
	}
	if status == StatusUpdated {
		log.Printf("ddns: updated %s (%s) -> %s", task.Domain, task.RecordType, newIP)
	}
	notifier := s.notifier
	summary := s.summary
	s.mu.Unlock()
	summary.trigger()

	if notifier.Enabled() {
		switch {
		case status == StatusUpdated:
			detail := fmt.Sprintf("%s (%s) -> %s", task.Domain, task.RecordType, newIP)
			if oldIP != "" && !equalIP(oldIP, newIP) {
				detail = fmt.Sprintf("%s (%s) %s -> %s", task.Domain, task.RecordType, oldIP, newIP)
			}
			notifier.Send(context.Background(), "DDNS 记录已更新", detail, "info", "ddns-up-"+task.ID)
		case status == StatusError && prevStatus != StatusError:
			notifier.Send(context.Background(), "DDNS 同步失败", fmt.Sprintf("%s (%s)：%s", task.Domain, task.RecordType, msg), "warn", "ddns-err-"+task.ID)
		case prevStatus == StatusError && status != StatusError:
			detail := fmt.Sprintf("%s (%s) 已恢复正常", task.Domain, task.RecordType)
			if newIP != "" {
				detail += "（" + newIP + "）"
			}
			notifier.Send(context.Background(), "DDNS 已恢复正常", detail, "info", "ddns-ok-"+task.ID)
		}
	}
	return SyncResult{
		TaskID:  task.ID,
		Domain:  task.Domain,
		OldIP:   oldIP,
		NewIP:   newIP,
		Status:  status,
		Message: msg,
	}
}

// TriggerWANEvent requests a debounced DDNS sync after a host WAN-up event.
// Unlike manual sync, unchanged IPs still hit the scheduled fast path (zero flash wear).
func (s *Store) TriggerWANEvent() {
	s.setWANSignal(wanSignalUp)
}

// CancelPendingWANEvent cancels any armed WAN debounce timer when WAN drops (up: false),
// so rapid up->down flaps do not fire a doomed sync that clears error backoff.
func (s *Store) CancelPendingWANEvent() {
	s.setWANSignal(wanSignalDown)
}

func (s *Store) setWANSignal(sig uint8) {
	if s == nil || s.wanCh == nil {
		return
	}
	s.mu.Lock()
	s.wanSignal = sig
	s.mu.Unlock()
	select {
	case s.wanCh <- struct{}{}:
	default:
	}
}

func (s *Store) runScheduledSync(ctx context.Context, clearBackoff bool) {
	if clearBackoff {
		s.mu.Lock()
		for _, rt := range s.runtime {
			if rt != nil {
				rt.backoffUntil = time.Time{}
			}
		}
		s.mu.Unlock()
	}
	syncCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	_, _ = s.Sync(syncCtx, "", false)
	cancel()
}

func (s *Store) runScheduler(ctx context.Context) {
	debounce := s.wanDebounce
	if debounce <= 0 {
		debounce = defaultWANDebounce
	}
	initDelay := s.initDelay
	if initDelay <= 0 {
		initDelay = 3 * time.Second
	}

	var debounceTimer *time.Timer
	var debounceCh <-chan time.Time
	defer func() {
		if debounceTimer != nil {
			debounceTimer.Stop()
		}
	}()
	cancelWAN := func() {
		if debounceTimer == nil {
			return
		}
		if !debounceTimer.Stop() {
			select {
			case <-debounceTimer.C:
			default:
			}
		}
		debounceTimer = nil
		debounceCh = nil
	}
	scheduleWAN := func() {
		if debounceTimer == nil {
			debounceTimer = time.NewTimer(debounce)
			debounceCh = debounceTimer.C
			return
		}
		if !debounceTimer.Stop() {
			select {
			case <-debounceTimer.C:
			default:
			}
		}
		debounceTimer.Reset(debounce)
	}
	applyWANSignal := func() {
		s.mu.Lock()
		sig := s.wanSignal
		s.wanSignal = wanSignalNone
		s.mu.Unlock()
		switch sig {
		case wanSignalUp:
			scheduleWAN()
		case wanSignalDown:
			cancelWAN()
		}
	}

	// Initial quick pass shortly after startup to ensure records converge promptly.
	initTimer := time.NewTimer(initDelay)
	defer initTimer.Stop()
	initDone := false
	for !initDone {
		select {
		case <-ctx.Done():
			return
		case <-s.wanCh:
			applyWANSignal()
		case <-initTimer.C:
			s.runScheduledSync(ctx, false)
			initDone = true
		}
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wanCh:
			applyWANSignal()
		case <-debounceCh:
			s.mu.Lock()
			canceled := s.wanSignal == wanSignalDown
			if canceled {
				s.wanSignal = wanSignalNone
			}
			s.mu.Unlock()
			debounceCh = nil
			debounceTimer = nil
			if canceled {
				continue
			}
			s.runScheduledSync(ctx, true)
		case <-ticker.C:
			s.mu.Lock()
			due := !s.now().Before(s.nextSyncAt)
			s.mu.Unlock()
			if due {
				s.runScheduledSync(ctx, false)
			}
		}
	}
}
