package applet

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

type hostNotifier struct {
	url    string
	token  string
	client *http.Client
}

func newHostNotifierFromEnv() *hostNotifier {
	return newHostNotifier(os.Getenv("RPKG_NOTIFY_URL"), os.Getenv("RPKG_NOTIFY_TOKEN"), nil)
}

func newHostNotifier(rawURL, token string, client *http.Client) *hostNotifier {
	rawURL = strings.TrimSpace(rawURL)
	token = strings.TrimSpace(token)
	if client == nil {
		client = &http.Client{
			Timeout:   8 * time.Second,
			Transport: &http.Transport{Proxy: nil},
		}
	}
	return &hostNotifier{url: rawURL, token: token, client: client}
}

func (n *hostNotifier) Enabled() bool {
	return n != nil && n.url != "" && n.token != ""
}

func (n *hostNotifier) Send(ctx context.Context, title, message, level, key string) {
	if !n.Enabled() || strings.TrimSpace(message) == "" {
		return
	}
	body, err := json.Marshal(map[string]string{
		"title":   strings.TrimSpace(title),
		"message": strings.TrimSpace(message),
		"level":   strings.TrimSpace(level),
		"key":     strings.TrimSpace(key),
	})
	if err != nil {
		return
	}
	sendCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(sendCtx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+n.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		log.Printf("ddns: host notify skipped: %v", err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
}
