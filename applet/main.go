// Command ddns implements the lightweight multi-provider DDNS plugin for ZTEPlus v2.
package applet

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed web/*
var embeddedWeb embed.FS

func runSyncCLI(listen string) error {
	client := &http.Client{
		Timeout:   18 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+listen+"/api/sync", strings.NewReader("{}"))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var res struct {
		Count   int `json:"count"`
		Results []struct {
			Domain  string `json:"domain"`
			Status  string `json:"status"`
			NewIP   string `json:"new_ip"`
			Message string `json:"message"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		fmt.Println(strings.TrimSpace(string(body)))
		return nil
	}
	if len(res.Results) == 0 {
		fmt.Println("当前没有已启用的动态域名任务")
		return nil
	}
	parts := make([]string, 0, len(res.Results))
	for _, r := range res.Results {
		parts = append(parts, fmt.Sprintf("%s=%s(%s)", r.Domain, r.Status, r.NewIP))
	}
	fmt.Printf("同步完成（%d 项）：%s\n", len(res.Results), strings.Join(parts, " | "))
	return nil
}

func envPort(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	p, err := strconv.Atoi(v)
	if err != nil || p < 1 || p > 65535 {
		return fallback
	}
	return strconv.Itoa(p)
}

func Main() {
	defaultDir := os.Getenv("RPKG_DATA_DIR")
	if defaultDir == "" {
		defaultDir = "."
	}
	defaultListen := net.JoinHostPort("127.0.0.1", envPort("RPKG_ADMIN_PORT", "9112"))
	fsFlags := flag.NewFlagSet("ddns", flag.ContinueOnError)
	listen := fsFlags.String("listen", defaultListen, "HTTP listen address")
	dataDir := fsFlags.String("data-dir", defaultDir, "persistent data directory for state.json")
	syncNow := fsFlags.Bool("sync", false, "trigger an immediate DDNS sync against the running daemon and exit")
	if err := fsFlags.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}

	if *syncNow {
		if err := runSyncCLI(*listen); err != nil {
			fmt.Fprintf(os.Stderr, "ddns: 立即同步失败: %v\n", err)
			os.Exit(1)
		}
		return
	}

	log.SetFlags(log.LstdFlags)

	store, err := newStore(*dataDir, ProviderConfig{}, defaultNetSnapshot())
	if err != nil {
		log.Fatalf("ddns: init store failed: %v", err)
	}
	webSub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		log.Fatalf("ddns: embedded web failed: %v", err)
	}
	app := newAppServer(store, webSub)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           app,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	store.summary.start(ctx)
	schedDone := make(chan struct{})
	go func() {
		defer close(schedDone)
		store.runScheduler(ctx)
	}()

	eventsDone := make(chan struct{})
	if evClient := newHostEventClientFromEnv(); evClient.Enabled() {
		go func() {
			defer close(eventsDone)
			evClient.SubscribeEvents(ctx, func(evType string, data []byte) {
				handleHostEvent(evType, data, store.TriggerWANEvent, store.CancelPendingWANEvent)
			})
		}()
	} else {
		close(eventsDone)
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("ddns: listening on %s (data-dir=%s)", *listen, *dataDir)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		stop()
		<-eventsDone
		<-schedDone
		store.summary.stop()
		log.Fatalf("ddns: server error: %v", err)
	case <-ctx.Done():
		log.Printf("ddns: shutting down")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		<-eventsDone
		<-schedDone
		store.summary.stop()
	}
}
