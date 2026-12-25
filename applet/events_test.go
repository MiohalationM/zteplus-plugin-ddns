package applet

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewHostEventClientValidation(t *testing.T) {
	if c := newHostEventClient("", "tok", nil); c != nil {
		t.Fatal("expected nil for empty host API")
	}
	if c := newHostEventClient("http://127.0.0.1:9099", "", nil); c != nil {
		t.Fatal("expected nil for empty token")
	}
	if c := newHostEventClient("https://127.0.0.1:9099", "tok", nil); c != nil {
		t.Fatal("expected nil for https scheme")
	}
	if c := newHostEventClient("http://192.168.5.1:9099", "tok", nil); c != nil {
		t.Fatal("expected nil for non-loopback host")
	}
	if c := newHostEventClient("http://user:pass@127.0.0.1:9099", "tok", nil); c != nil {
		t.Fatal("expected nil for userinfo")
	}
	if c := newHostEventClient("http://127.0.0.1:9099/", "tok", nil); c == nil || !c.Enabled() {
		t.Fatal("expected valid loopback IPv4 client")
	}
	if c := newHostEventClient("http://[::1]:9099", "tok", nil); c == nil || !c.Enabled() {
		t.Fatal("expected valid loopback IPv6 client")
	}
}

func TestSSEWANChangedParsingAndDispatch(t *testing.T) {
	sseBody := strings.Join([]string{
		": connected",
		"",
		"event: wan_changed",
		`data: {"iface":"ppp0","up":true}`,
		"",
		"event: wan_changed",
		`data: {"iface":"ppp0","up":false}`,
		"",
		"event: wan_changed",
		`data: {"type":"wan_changed","time":"2026-12-25T07:00:00Z","payload":{"iface":"ppp0","up":false}}`,
		"",
		"event: wan_changed",
		`data: {"type":"wan_changed","time":"2026-12-25T07:00:01Z","payload":{"iface":"ppp0","up":true}}`,
		"",
		"event: wan_changed",
		`data: {"iface":"ppp0",`,
		`data: "up":true}`,
		"",
		"event: wan_changed",
		`data: {}`,
		"",
		"event: wan_ip_changed",
		`data: {}`,
		"",
		"event: wan_reconnected",
		`data: {}`,
		"",
		"event: device_online",
		`data: {"ip":"192.168.5.10"}`,
		"",
		": ping",
		"",
		"",
	}, "\n")

	mockHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-sse-token" || r.URL.Path != "/v1/events" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, sseBody)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}))
	defer mockHost.Close()

	type gotEvent struct {
		evType string
		data   string
		synced bool
	}
	var (
		mu        sync.Mutex
		events    []gotEvent
		upCalls   int
		downCalls int
	)
	client := newHostEventClient(mockHost.URL, "test-sse-token", mockHost.Client())
	if err := client.readEventStream(context.Background(), func(evType string, data []byte) {
		synced := handleHostEvent(evType, data, func() {
			mu.Lock()
			upCalls++
			mu.Unlock()
		}, func() {
			mu.Lock()
			downCalls++
			mu.Unlock()
		})
		mu.Lock()
		events = append(events, gotEvent{evType: evType, data: string(data), synced: synced})
		mu.Unlock()
	}); err != nil {
		t.Fatalf("readEventStream: %v", err)
	}

	want := []gotEvent{
		{evType: "wan_changed", data: `{"iface":"ppp0","up":true}`, synced: true},
		{evType: "wan_changed", data: `{"iface":"ppp0","up":false}`, synced: false},
		{evType: "wan_changed", data: `{"type":"wan_changed","time":"2026-12-25T07:00:00Z","payload":{"iface":"ppp0","up":false}}`, synced: false},
		{evType: "wan_changed", data: `{"type":"wan_changed","time":"2026-12-25T07:00:01Z","payload":{"iface":"ppp0","up":true}}`, synced: true},
		{evType: "wan_changed", data: "{\"iface\":\"ppp0\",\n\"up\":true}", synced: true},
		{evType: "wan_changed", data: `{}`, synced: true},
		{evType: "wan_ip_changed", data: `{}`, synced: true},
		{evType: "wan_reconnected", data: `{}`, synced: true},
		{evType: "device_online", data: `{"ip":"192.168.5.10"}`, synced: false},
	}
	if len(events) != len(want) {
		t.Fatalf("got %d events, want %d: %+v", len(events), len(want), events)
	}
	for i, w := range want {
		if events[i] != w {
			t.Fatalf("event[%d] = %+v, want %+v", i, events[i], w)
		}
	}
	if upCalls != 6 || downCalls != 2 {
		t.Fatalf("expected 6 up triggers and 2 down cancels, got up=%d down=%d", upCalls, downCalls)
	}

	// Verify 403/404 stop retrying via errEventsUnsupported.
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		c := newHostEventClient(srv.URL, "tok", srv.Client())
		err := c.readEventStream(context.Background(), func(string, []byte) {})
		srv.Close()
		if !errors.Is(err, errEventsUnsupported) {
			t.Fatalf("HTTP %d: got err=%v, want errEventsUnsupported", code, err)
		}
	}
}

func TestWANEventDebouncedSyncClearsBackoffAndSkipsUnchanged(t *testing.T) {
	var (
		failMode atomic.Bool
		hits     atomic.Int32
		curIP    atomic.Value
	)
	failMode.Store(true)
	curIP.Store("1.2.3.4")

	syncedCh := make(chan int32, 8)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if failMode.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			syncedCh <- n
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		syncedCh <- n
	}))
	defer ts.Close()

	snap := netSnapshot{listInterfaces: func() ([]InterfaceInfo, error) {
		return []InterfaceInfo{{Name: "ppp0", Up: true, IPv4: []string{curIP.Load().(string)}}}, nil
	}}
	store, err := newStore(t.TempDir(), ProviderConfig{Client: ts.Client()}, snap)
	if err != nil {
		t.Fatal(err)
	}
	store.freeSpaceFn = func(string) (uint64, error) { return 10 << 20, nil }
	store.initDelay = 10 * time.Millisecond
	store.wanDebounce = 30 * time.Millisecond

	_, err = store.CreateTask(TaskInput{
		Provider:   ProviderWebhook,
		Domain:     "nas.example.com",
		RecordType: "A",
		IPSource:   IPSourceInterface,
		WebhookURL: ts.URL + "/hook?ip={ip}",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Put task into error backoff (simulating cold boot with WAN down).
	_, _ = store.Sync(context.Background(), "", false)
	_, _ = store.Sync(context.Background(), "", false)
	if hits.Load() != 2 {
		t.Fatalf("expected 2 initial failure hits, got %d", hits.Load())
	}
	// Drain buffered signals.
	for len(syncedCh) > 0 {
		<-syncedCh
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		store.runScheduler(ctx)
	}()

	// Initial scheduler pass respects backoff (still 2 hits).
	time.Sleep(50 * time.Millisecond)
	if hits.Load() != 2 {
		t.Fatalf("expected backoff to suppress startup retry, got %d", hits.Load())
	}

	// WAN recovers: burst of 3 rapid wan_changed events must coalesce into 1 sync and clear backoff!
	failMode.Store(false)
	store.TriggerWANEvent()
	store.TriggerWANEvent()
	store.TriggerWANEvent()

	select {
	case n := <-syncedCh:
		if n != 3 {
			t.Fatalf("expected hit #3 after debounced WAN event, got %d", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for WAN-triggered DDNS sync (hits=%d)", hits.Load())
	}
	time.Sleep(80 * time.Millisecond)
	if got := hits.Load(); got != 3 {
		t.Fatalf("expected burst debounced into 1 request, got total hits=%d", got)
	}

	// Another wan_changed with unchanged IP must skip provider call (zero flash wear).
	store.TriggerWANEvent()
	time.Sleep(80 * time.Millisecond)
	if got := hits.Load(); got != 3 {
		t.Fatalf("expected unchanged IP after WAN event to skip provider call, got hits=%d", got)
	}

	cancel()
	<-done
}

func TestWANEventCancelDebounceOnDown(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	snap := netSnapshot{listInterfaces: func() ([]InterfaceInfo, error) {
		return []InterfaceInfo{{Name: "ppp0", Up: true, IPv4: []string{"1.2.3.4"}}}, nil
	}}
	store, err := newStore(t.TempDir(), ProviderConfig{Client: ts.Client()}, snap)
	if err != nil {
		t.Fatal(err)
	}
	store.freeSpaceFn = func(string) (uint64, error) { return 10 << 20, nil }
	store.initDelay = 10 * time.Millisecond
	store.wanDebounce = 60 * time.Millisecond

	_, err = store.CreateTask(TaskInput{
		Provider:   ProviderWebhook,
		Domain:     "nas.example.com",
		RecordType: "A",
		IPSource:   IPSourceInterface,
		WebhookURL: ts.URL + "/hook?ip={ip}",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Put task into error backoff.
	_, _ = store.Sync(context.Background(), "", false)
	_, _ = store.Sync(context.Background(), "", false)
	if hits.Load() != 2 {
		t.Fatalf("expected 2 initial failure hits, got %d", hits.Load())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		store.runScheduler(ctx)
	}()

	// Wait past initial startup pass (backoff keeps hits at 2).
	time.Sleep(40 * time.Millisecond)
	if hits.Load() != 2 {
		t.Fatalf("expected backoff to suppress startup retry, got %d", hits.Load())
	}

	// Rapid up -> down flap within debounce window must cancel pending sync and preserve backoff.
	store.TriggerWANEvent()
	time.Sleep(15 * time.Millisecond)
	store.CancelPendingWANEvent()
	time.Sleep(120 * time.Millisecond)
	if got := hits.Load(); got != 2 {
		t.Fatalf("expected wan_changed up=false to cancel pending sync, got hits=%d", got)
	}
	store.mu.Lock()
	var hasBackoff bool
	for _, rt := range store.runtime {
		if rt != nil && !rt.backoffUntil.IsZero() {
			hasBackoff = true
		}
	}
	store.mu.Unlock()
	if !hasBackoff {
		t.Fatal("expected error backoff to remain intact after canceled WAN flap")
	}

	// Also verify back-to-back up then down before scheduler reads signal cancels cleanly.
	store.TriggerWANEvent()
	store.CancelPendingWANEvent()
	time.Sleep(120 * time.Millisecond)
	if got := hits.Load(); got != 2 {
		t.Fatalf("expected coalesced up->down to skip sync, got hits=%d", got)
	}

	cancel()
	<-done
}

func TestManifestDeclaresEventsSub(t *testing.T) {
	for _, name := range []string{"../manifest.json", "../manifest.shared.json"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var m struct {
			Version     string   `json:"version"`
			Revision    int      `json:"revision"`
			HostAPI     []string `json:"host_api"`
			RequiresPkg struct {
				ID         string `json:"id"`
				MinVersion string `json:"min_version"`
			} `json:"requires_pkg"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		hasEvents := false
		for _, sc := range m.HostAPI {
			if sc == "events:sub" {
				hasEvents = true
			}
		}
		if !hasEvents {
			t.Fatalf("%s missing host_api scope events:sub: %v", name, m.HostAPI)
		}
		if m.RequiresPkg.ID != "zteplus-box" || m.RequiresPkg.MinVersion != "2.3.0" {
			t.Fatalf("%s unexpected requires_pkg: %+v", name, m.RequiresPkg)
		}
	}
}
