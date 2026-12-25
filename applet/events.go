package applet

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

var errEventsUnsupported = errors.New("host event stream unsupported or unauthorized")

var eventBackoffSchedule = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	5 * time.Second,
	10 * time.Second,
	30 * time.Second,
}

type hostEventClient struct {
	baseURL string
	token   string
	client  *http.Client
}

func newHostEventClientFromEnv() *hostEventClient {
	return newHostEventClient(os.Getenv("RPKG_HOST_API"), os.Getenv("RPKG_HOST_TOKEN"), nil)
}

func newHostEventClient(hostAPI, token string, client *http.Client) *hostEventClient {
	base := strings.TrimRight(strings.TrimSpace(hostAPI), "/")
	token = strings.TrimSpace(token)
	if base == "" || token == "" {
		return nil
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || u.User != nil {
		return nil
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return nil
	}
	if client == nil {
		client = &http.Client{
			Transport: &http.Transport{
				Proxy:                 nil,
				DisableKeepAlives:     true,
				ResponseHeaderTimeout: 10 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &hostEventClient{
		baseURL: base,
		token:   token,
		client:  client,
	}
}

func (c *hostEventClient) Enabled() bool {
	return c != nil && c.baseURL != "" && c.token != ""
}

// SubscribeEvents maintains a long-lived SSE stream to $RPKG_HOST_API/v1/events.
func (c *hostEventClient) SubscribeEvents(ctx context.Context, onEvent func(eventType string, data []byte)) {
	if !c.Enabled() || onEvent == nil {
		return
	}
	attempt := 0
	for {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		err := c.readEventStream(ctx, onEvent)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errEventsUnsupported) {
			log.Printf("ddns: host event stream unavailable (%v), continuing with periodic polling", err)
			return
		}
		if time.Since(started) >= 30*time.Second {
			attempt = 0
		}
		delay := eventBackoffSchedule[min(attempt, len(eventBackoffSchedule)-1)]
		attempt++
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (c *hostEventClient) readEventStream(ctx context.Context, onEvent func(eventType string, data []byte)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%w: HTTP %d", errEventsUnsupported, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("SSE HTTP %d", resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 4096), 64*1024)
	curEvent := ""
	var dataLines []string
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if curEvent != "" {
				var data []byte
				if len(dataLines) > 0 {
					data = []byte(strings.Join(dataLines, "\n"))
				}
				onEvent(curEvent, data)
			}
			curEvent = ""
			dataLines = nil
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimPrefix(line, "data:")
			val = strings.TrimPrefix(val, " ")
			dataLines = append(dataLines, val)
		}
	}
	return scanner.Err()
}

type wanChangedPayload struct {
	Iface   string `json:"iface"`
	Up      *bool  `json:"up"`
	Payload *struct {
		Iface string `json:"iface"`
		Up    *bool  `json:"up"`
	} `json:"payload"`
}

func parseWANChangedPayload(data []byte) (up *bool, iface string) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, ""
	}
	var ev wanChangedPayload
	if err := json.Unmarshal(trimmed, &ev); err != nil {
		return nil, ""
	}
	up = ev.Up
	iface = strings.TrimSpace(ev.Iface)
	// ZTEPlus host wraps event fields inside {"type":...,"time":...,"payload":{...}}.
	if ev.Payload != nil {
		if ev.Payload.Up != nil {
			up = ev.Payload.Up
		}
		if pIface := strings.TrimSpace(ev.Payload.Iface); pIface != "" {
			iface = pIface
		}
	}
	return up, iface
}

func handleHostEvent(evType string, data []byte, onUp, onDown func()) bool {
	switch evType {
	case "wan_changed":
		up, iface := parseWANChangedPayload(data)
		if up != nil && !*up {
			if iface != "" {
				log.Printf("ddns: received host event %q (iface=%s, up=false), canceling pending sync", evType, iface)
			} else {
				log.Printf("ddns: received host event %q (up=false), canceling pending sync", evType)
			}
			if onDown != nil {
				onDown()
			}
			return false
		}
		switch {
		case up != nil && iface != "":
			log.Printf("ddns: received host event %q (iface=%s, up=%t), scheduling debounced sync", evType, iface, *up)
		case up != nil:
			log.Printf("ddns: received host event %q (up=%t), scheduling debounced sync", evType, *up)
		case iface != "":
			log.Printf("ddns: received host event %q (iface=%s), scheduling debounced sync", evType, iface)
		default:
			log.Printf("ddns: received host event %q, scheduling debounced sync", evType)
		}
		if onUp != nil {
			onUp()
		}
		return true
	case "wan_ip_changed", "wan_reconnected":
		log.Printf("ddns: received host event %q, scheduling debounced sync", evType)
		if onUp != nil {
			onUp()
		}
		return true
	default:
		return false
	}
}
