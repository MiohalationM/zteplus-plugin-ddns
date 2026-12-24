package applet

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebhookOriginEdits(t *testing.T) {
	headers := "Authorization: Bearer " + t.Name() + "\nX-Custom: " + t.Name()
	in := TaskInput{Provider: ProviderWebhook, Domain: "host.example", WebhookURL: "https://hook.example/old", WebhookHeaders: headers}
	old, err := validateAndBuildTask(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ url, supplied, want string }{
		{"https://HOOK.example:443/new", "", headers},
		{"http://hook.example/new", "", ""},
		{"https://other.example/new", "", ""},
		{"https://hook.example:8443/new", "", ""},
		{"https://other.example/new", "X-New: replacement", "X-New: replacement"},
	} {
		in.WebhookURL, in.WebhookHeaders = tc.url, tc.supplied
		got, err := validateAndBuildTask(in, &old)
		if err != nil || got.WebhookHeaders != tc.want {
			t.Errorf("headers for %s: %q, err=%v", tc.url, got.WebhookHeaders, err)
		}
	}
}

func TestWebhookRedirectPolicy(t *testing.T) {
	var externalHits atomic.Int32
	external := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { externalHits.Add(1) }))
	defer external.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/same", http.StatusTemporaryRedirect)
		case "/same":
			if r.Header.Get("X-Custom") != t.Name() {
				t.Error("missing same-origin header")
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Redirect(w, r, external.URL, http.StatusTemporaryRedirect)
		}
	}))
	defer origin.Close()
	cfg := ProviderConfig{Client: origin.Client()}
	task := Task{WebhookURL: origin.URL + "/start", WebhookHeaders: "X-Custom: " + t.Name()}
	if _, err := syncWebhook(t.Context(), cfg, &task, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	task.WebhookURL = origin.URL + "/cross"
	if _, err := syncWebhook(t.Context(), cfg, &task, "192.0.2.1"); err == nil || externalHits.Load() != 0 || cfg.Client.CheckRedirect != nil {
		t.Fatalf("redirect err=%v external hits=%d", err, externalHits.Load())
	}
}

func TestSyncRevisionAndStaleResult(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	snap := netSnapshot{listInterfaces: func() ([]InterfaceInfo, error) {
		return []InterfaceInfo{{Name: "wan", Up: true, IPv4: []string{"192.0.2.1"}}}, nil
	}}
	s, err := newStore(t.TempDir(), ProviderConfig{Client: srv.Client()}, snap)
	if err != nil {
		t.Fatal(err)
	}
	in := TaskInput{Provider: ProviderWebhook, Domain: "old.example", RecordType: "A", Iface: "wan", WebhookURL: srv.URL + "/{domain}"}
	tv, err := s.CreateTask(in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sync(t.Context(), "", false); err != nil || hits.Load() != 1 {
		t.Fatalf("initial sync: %v", err)
	}
	old := s.state.Tasks[0]
	in.Name = "renamed"
	if view, err := s.UpdateTask(tv.ID, in); err != nil || view.LastIP == "" || s.state.Tasks[0].Revision != old.Revision {
		t.Fatalf("name edit lost state: %+v %v", view, err)
	}
	in.Domain = "new.example"
	view, err := s.UpdateTask(tv.ID, in)
	if err != nil || view.LastStatus != StatusIdle || view.LastIP != "" || view.LastSyncAt != "" || view.LastMessage != "" || s.state.Tasks[0].Revision != old.Revision+1 || s.nextSyncAt.After(s.now()) {
		t.Fatalf("domain edit: %+v %v", view, err)
	}
	stale := s.commitResult(old, old.LastIP, "192.0.2.2", StatusUpdated, "obsolete", time.Now(), "obsolete", true)
	if stale.Status != StatusError || len(s.History()) != 1 || s.state.Tasks[0].LastIP != "" || s.runtime[tv.ID] != nil {
		t.Fatal("stale result committed after edit")
	}
	if _, err := s.Sync(t.Context(), "", false); err != nil || hits.Load() != 2 {
		t.Fatalf("same IP must sync new name: %v", err)
	}
}

func TestPersistentFailureWritesOnlyTransition(t *testing.T) {
	s, err := newStore(t.TempDir(), ProviderConfig{}, netSnapshot{})
	if err != nil {
		t.Fatal(err)
	}
	task := Task{ID: "test", LastIP: "192.0.2.1", LastStatus: StatusUpdated}
	s.state.Tasks = []Task{task}
	writes := 0
	s.freeSpaceFn = func(string) (uint64, error) { writes++; return 10 << 20, nil }
	for i, ip := range []string{"192.0.2.2", "192.0.2.2", "192.0.2.3"} {
		now := time.Unix(int64(i), 0)
		s.commitResult(task, task.LastIP, ip, StatusError, "failed "+ip, now, now.UTC().Format(time.RFC3339), i == 2)
	}
	view := s.ListTasks()[0]
	if writes != 1 || view.LastIP != task.LastIP || view.ConsecutiveFails != 3 || view.LastMessage != "failed 192.0.2.3" || view.LastSyncAt != "1970-01-01T00:00:02Z" {
		t.Fatalf("writes=%d view=%+v", writes, view)
	}
	if _, err := s.SetInterval(10); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"consecutive_fails", "last_sync_at", "last_message"} {
		if strings.Contains(string(raw), key) {
			t.Fatalf("persisted transient %s", key)
		}
	}
}

func TestSerializedStateFlashFloor(t *testing.T) {
	s, err := newStore(t.TempDir(), ProviderConfig{}, netSnapshot{})
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1, 64 << 10} {
		s.state.Tasks = []Task{{WebhookBody: strings.Repeat("x", size)}}
		raw, err := json.MarshalIndent(s.state, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		free := minFlashFreeBytes + max(uint64(64<<10), uint64(len(raw)+1+16*1024)) - 1
		s.freeSpaceFn = func(string) (uint64, error) { return free, nil }
		if err := s.saveLocked(); !errors.Is(err, errLowStorage) {
			t.Fatalf("below floor: %v", err)
		}
		free++
		if err := s.saveLocked(); err != nil {
			t.Fatalf("at floor: %v", err)
		}
	}
}
