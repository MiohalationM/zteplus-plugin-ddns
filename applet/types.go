package applet

import "time"

const (
	minFlashFreeBytes  uint64 = 2621440 // 2.5 MiB hard floor on /Plugin
	flashSafetyMargin  uint64 = 65536   // 64 KiB extra headroom
	maxHistoryEntries         = 40
	defaultIntervalMin        = 5
	minIntervalMin            = 1
	maxIntervalMin            = 1440
	defaultTTL                = 600
	errorBackoff              = 15 * time.Minute
	defaultWANDebounce        = 3 * time.Second
	httpTimeout               = 15 * time.Second
)

const (
	ProviderCloudflare = "cloudflare"
	ProviderAliDNS     = "alidns"
	ProviderDNSPod     = "dnspod"
	ProviderWebhook    = "webhook"

	IPSourceInterface = "interface"
	IPSourceIPv6Pfx   = "ipv6_prefix_suffix"
	IPSourceURL       = "url"

	StatusIdle      = "idle"
	StatusUnchanged = "unchanged"
	StatusUpdated   = "updated"
	StatusError     = "error"
)

// State is the persistent state saved to state.json (mode 0600).
type State struct {
	IntervalMinutes int    `json:"interval_minutes"`
	Tasks           []Task `json:"tasks"`
}

// Task stores a single DDNS synchronization rule including credentials.
// Credentials are never returned verbatim by HTTP GET APIs.
type Task struct {
	Revision   uint64 `json:"revision"`
	ID         string `json:"id"`
	Name       string `json:"name,omitempty"`
	Enabled    bool   `json:"enabled"`
	Provider   string `json:"provider"`
	Domain     string `json:"domain"`
	Zone       string `json:"zone,omitempty"`
	ZoneID     string `json:"zone_id,omitempty"`
	RecordType string `json:"record_type"` // "A" | "AAAA"
	TTL        int    `json:"ttl"`
	Proxied    bool   `json:"proxied,omitempty"`

	IPSource   string `json:"ip_source"` // "interface" | "ipv6_prefix_suffix" | "url"
	Iface      string `json:"iface,omitempty"`
	IPv6Suffix string `json:"ipv6_suffix,omitempty"`
	IPURL      string `json:"ip_url,omitempty"`

	// Sensitive fields (never exposed raw in API responses).
	Token          string `json:"token,omitempty"`
	AccessKey      string `json:"access_key,omitempty"`
	AccessSecret   string `json:"access_secret,omitempty"`
	WebhookURL     string `json:"webhook_url,omitempty"`
	WebhookMethod  string `json:"webhook_method,omitempty"`
	WebhookBody    string `json:"webhook_body,omitempty"`
	WebhookHeaders string `json:"webhook_headers,omitempty"`

	// Runtime status.
	LastIP           string `json:"last_ip,omitempty"`
	LastSyncAt       string `json:"last_sync_at,omitempty"`
	LastStatus       string `json:"last_status,omitempty"`
	LastMessage      string `json:"last_message,omitempty"`
	ConsecutiveFails int    `json:"-"`
}

// TaskView is the redacted API representation of Task.
type TaskView struct {
	ID         string `json:"id"`
	Name       string `json:"name,omitempty"`
	Enabled    bool   `json:"enabled"`
	Provider   string `json:"provider"`
	Domain     string `json:"domain"`
	Zone       string `json:"zone,omitempty"`
	ZoneID     string `json:"zone_id,omitempty"`
	RecordType string `json:"record_type"`
	TTL        int    `json:"ttl"`
	Proxied    bool   `json:"proxied,omitempty"`

	IPSource   string `json:"ip_source"`
	Iface      string `json:"iface,omitempty"`
	IPv6Suffix string `json:"ipv6_suffix,omitempty"`
	IPURL      string `json:"ip_url,omitempty"`

	TokenSet         bool   `json:"token_set"`
	TokenMasked      string `json:"token_masked,omitempty"`
	AccessKey        string `json:"access_key,omitempty"`
	SecretSet        bool   `json:"secret_set"`
	SecretMasked     string `json:"secret_masked,omitempty"`
	HeadersSet       bool   `json:"headers_set"`
	WebhookURLMasked string `json:"webhook_url_masked,omitempty"`
	WebhookMethod    string `json:"webhook_method,omitempty"`
	WebhookBody      string `json:"webhook_body,omitempty"`

	LastIP           string `json:"last_ip,omitempty"`
	LastSyncAt       string `json:"last_sync_at,omitempty"`
	LastStatus       string `json:"last_status"`
	LastMessage      string `json:"last_message,omitempty"`
	ConsecutiveFails int    `json:"consecutive_fails"`
}

// TaskInput represents create/update JSON sent by the UI or API callers.
type TaskInput struct {
	Name       string `json:"name"`
	Enabled    *bool  `json:"enabled"`
	Provider   string `json:"provider"`
	Domain     string `json:"domain"`
	Zone       string `json:"zone"`
	ZoneID     string `json:"zone_id"`
	RecordType string `json:"record_type"`
	TTL        *int   `json:"ttl"`
	Proxied    *bool  `json:"proxied"`

	IPSource   string `json:"ip_source"`
	Iface      string `json:"iface"`
	IPv6Suffix string `json:"ipv6_suffix"`
	IPURL      string `json:"ip_url"`

	Token          string `json:"token"`
	AccessKey      string `json:"access_key"`
	AccessSecret   string `json:"access_secret"`
	WebhookURL     string `json:"webhook_url"`
	WebhookMethod  string `json:"webhook_method"`
	WebhookBody    string `json:"webhook_body"`
	WebhookHeaders string `json:"webhook_headers"`
}

// HistoryEntry records one sync attempt in RAM.
type HistoryEntry struct {
	Time       string `json:"time"`
	TaskID     string `json:"task_id"`
	Domain     string `json:"domain"`
	RecordType string `json:"record_type"`
	Provider   string `json:"provider"`
	OldIP      string `json:"old_ip,omitempty"`
	NewIP      string `json:"new_ip,omitempty"`
	Status     string `json:"status"`
	Message    string `json:"message,omitempty"`
}

// InterfaceInfo describes a network interface and its public addresses.
type InterfaceInfo struct {
	Name         string   `json:"name"`
	Up           bool     `json:"up"`
	IPv4         []string `json:"ipv4"`
	IPv6         []string `json:"ipv6"`
	IPv6Prefixes []string `json:"ipv6_prefixes"`
}

// PreviewRequest is the input payload for POST /api/preview-ip.
type PreviewRequest struct {
	RecordType string `json:"record_type"`
	IPSource   string `json:"ip_source"`
	Iface      string `json:"iface"`
	IPv6Suffix string `json:"ipv6_suffix"`
	IPURL      string `json:"ip_url"`
}

// PreviewResponse is returned by POST /api/preview-ip.
type PreviewResponse struct {
	IP     string `json:"ip"`
	Source string `json:"source"`
	Detail string `json:"detail,omitempty"`
}

// StatusResponse is returned by GET /api/status.
type StatusResponse struct {
	IntervalMinutes int             `json:"interval_minutes"`
	TaskCount       int             `json:"task_count"`
	EnabledCount    int             `json:"enabled_count"`
	UpdatedCount    int             `json:"updated_count"`
	ErrorCount      int             `json:"error_count"`
	Interfaces      []InterfaceInfo `json:"interfaces"`
	PublicIPv4      string          `json:"public_ipv4,omitempty"`
	IPv6Prefix      string          `json:"ipv6_prefix,omitempty"`
	NextSyncInS     int             `json:"next_sync_in_s"`
}

// SyncResult is returned by POST /api/sync.
type SyncResult struct {
	TaskID  string `json:"task_id"`
	Domain  string `json:"domain"`
	OldIP   string `json:"old_ip,omitempty"`
	NewIP   string `json:"new_ip,omitempty"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}
