package applet

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestHostNotifyOnIPChangeErrorAndRecovery(t *testing.T) {
	type payload struct {
		Title   string `json:"title"`
		Message string `json:"message"`
		Level   string `json:"level"`
		Key     string `json:"key"`
	}
	var mu sync.Mutex
	var got []payload

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var p payload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"delivered":true}`))
	}))
	defer srv.Close()

	store, err := newStore(t.TempDir(), ProviderConfig{}, netSnapshot{})
	if err != nil {
		t.Fatal(err)
	}
	store.freeSpaceFn = func(string) (uint64, error) { return 64 << 20, nil }
	store.notifier = newHostNotifier(srv.URL, "test-tok", srv.Client())

	_, err = store.CreateTask(TaskInput{
		Provider:   ProviderCloudflare,
		Domain:     "nas.example.com",
		RecordType: "AAAA",
		IPSource:   IPSourceInterface,
		ZoneID:     "z1",
		Token:      "cf-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	task := store.state.Tasks[0]
	store.mu.Unlock()

	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	ts := now.Format(time.RFC3339)

	// 1. Updated -> notifies.
	store.commitResult(task, "", "240e::1", StatusUpdated, "已更新", now, ts, false)
	// 2. Unchanged -> silent.
	store.commitResult(task, "240e::1", "240e::1", StatusUnchanged, "无变化", now.Add(time.Minute), ts, false)
	// 3. First error -> notifies once.
	store.commitResult(task, "240e::1", "", StatusError, "连接超时", now.Add(2*time.Minute), ts, false)
	// 4. Consecutive error -> no spam.
	store.commitResult(task, "240e::1", "", StatusError, "连接超时", now.Add(3*time.Minute), ts, false)
	// 5. Recovery (unchanged IP after error) -> notifies recovery.
	store.commitResult(task, "240e::1", "240e::1", StatusUnchanged, "已恢复", now.Add(4*time.Minute), ts, false)

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 3 {
		t.Fatalf("got %d notifications (%+v), want 3", len(got), got)
	}
	if got[0].Title != "DDNS 记录已更新" || got[0].Level != "info" {
		t.Fatalf("unexpected first notify: %+v", got[0])
	}
	if got[1].Title != "DDNS 同步失败" || got[1].Level != "warn" {
		t.Fatalf("unexpected second notify: %+v", got[1])
	}
	if got[2].Title != "DDNS 已恢复正常" || got[2].Level != "info" {
		t.Fatalf("unexpected third notify: %+v", got[2])
	}
}
