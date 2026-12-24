package applet

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSummaryReporterSkipsAndRedactsSecrets(t *testing.T) {
	t.Setenv("RPKG_HOST_API", "")
	t.Setenv("RPKG_HOST_TOKEN", "")
	if r := newSummaryReporterFromEnv(func() summaryPayload { return summaryPayload{Text: "ok"} }); r != nil {
		t.Fatal("expected nil reporter when env unset")
	}

	var hits atomic.Int32
	var rawBody, gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		var buf strings.Builder
		var p summaryPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode: %v", err)
		}
		b, _ := json.Marshal(p)
		buf.Write(b)
		rawBody = buf.String()
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st, err := newStore(t.TempDir(), ProviderConfig{}, defaultNetSnapshot())
	if err != nil {
		t.Fatalf("newStore: %v", err)
	}
	st.state.Tasks = []Task{
		{
			ID: "t1", Enabled: true, Provider: ProviderCloudflare, Domain: "home.example.com",
			Token: "cf-super-secret-token", AccessKey: "ak-secret", AccessSecret: "sk-secret",
			LastStatus: StatusUpdated, LastSyncAt: "2026-12-25T00:00:00Z",
		},
	}

	r := newSummaryReporter(srv.URL, "host-tok", st.buildSummary)
	if r == nil {
		t.Fatal("expected reporter")
	}
	data, err := marshalSummary(st.buildSummary())
	if err != nil {
		t.Fatalf("marshalSummary: %v", err)
	}
	if !r.post(context.Background(), data) {
		t.Fatal("expected post to succeed")
	}
	if hits.Load() != 1 || gotPath != "/v1/summary" || gotAuth != "Bearer host-tok" {
		t.Fatalf("unexpected request: hits=%d path=%q auth=%q", hits.Load(), gotPath, gotAuth)
	}
	for _, secret := range []string{"cf-super-secret-token", "ak-secret", "sk-secret"} {
		if strings.Contains(rawBody, secret) {
			t.Fatalf("summary leaked secret %q: %s", secret, rawBody)
		}
	}
	if !strings.Contains(rawBody, `"enabled":"1"`) || !strings.Contains(rawBody, `"synced":"1"`) {
		t.Fatalf("unexpected summary body: %s", rawBody)
	}
}
