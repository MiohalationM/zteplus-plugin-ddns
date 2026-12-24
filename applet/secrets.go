package applet

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	bearerTokenRE = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._\-+/=]+`)
	multiTLDs     = map[string]bool{
		"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true, "ac.cn": true,
		"co.uk": true, "org.uk": true, "gov.uk": true, "ac.uk": true,
		"co.jp": true, "ne.jp": true, "or.jp": true,
		"com.hk": true, "edu.hk": true, "org.hk": true,
		"com.tw": true, "org.tw": true, "net.tw": true,
		"com.au": true, "net.au": true, "org.au": true,
		"com.br": true, "com.sg": true, "co.kr": true,
	}
	domainLabelRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// maskSecret hides most of a credential while preserving minimal visual cues.
func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	r := []rune(s)
	switch {
	case len(r) <= 4:
		return "••••"
	case len(r) <= 8:
		return string(r[:1]) + "•••" + string(r[len(r)-1:])
	default:
		return string(r[:2]) + "•••" + string(r[len(r)-2:])
	}
}

// maskWebhookURL masks credentials and query parameter values in a webhook URL.
func maskWebhookURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "***"
	}
	if u.User != nil {
		u.User = url.UserPassword("***", "***")
	}
	if u.RawQuery != "" {
		parts := strings.Split(u.RawQuery, "&")
		masked := make([]string, 0, len(parts))
		for _, p := range parts {
			if p == "" {
				continue
			}
			k, _, hasEq := strings.Cut(p, "=")
			if hasEq {
				masked = append(masked, k+"=***")
			} else {
				masked = append(masked, p)
			}
		}
		u.RawQuery = strings.Join(masked, "&")
	}
	u.Fragment = ""
	return u.String()
}

// redactTask converts a Task to a safe TaskView with secrets masked.
func redactTask(t Task) TaskView {
	status := t.LastStatus
	if status == "" {
		status = StatusIdle
	}
	return TaskView{
		ID:               t.ID,
		Name:             t.Name,
		Enabled:          t.Enabled,
		Provider:         t.Provider,
		Domain:           t.Domain,
		Zone:             t.Zone,
		ZoneID:           t.ZoneID,
		RecordType:       t.RecordType,
		TTL:              t.TTL,
		Proxied:          t.Proxied,
		IPSource:         t.IPSource,
		Iface:            t.Iface,
		IPv6Suffix:       t.IPv6Suffix,
		IPURL:            t.IPURL,
		TokenSet:         t.Token != "",
		TokenMasked:      maskSecret(t.Token),
		AccessKey:        t.AccessKey,
		SecretSet:        t.AccessSecret != "",
		SecretMasked:     maskSecret(t.AccessSecret),
		HeadersSet:       strings.TrimSpace(t.WebhookHeaders) != "",
		WebhookURLMasked: maskWebhookURL(t.WebhookURL),
		WebhookMethod:    t.WebhookMethod,
		WebhookBody:      t.WebhookBody,
		LastIP:           t.LastIP,
		LastSyncAt:       t.LastSyncAt,
		LastStatus:       status,
		LastMessage:      t.LastMessage,
		ConsecutiveFails: t.ConsecutiveFails,
	}
}

// scrubSecrets removes any credential material belonging to task from msg.
func scrubSecrets(msg string, task *Task) string {
	if msg == "" {
		return ""
	}
	out := bearerTokenRE.ReplaceAllString(msg, "Bearer ***")
	if task == nil {
		return out
	}
	repl := func(secret string) {
		secret = strings.TrimSpace(secret)
		if len(secret) < 4 {
			return
		}
		out = strings.ReplaceAll(out, secret, "***")
		esc := url.QueryEscape(secret)
		if esc != secret {
			out = strings.ReplaceAll(out, esc, "***")
		}
	}
	repl(task.Token)
	repl(task.AccessSecret)
	if task.WebhookURL != "" {
		out = strings.ReplaceAll(out, task.WebhookURL, maskWebhookURL(task.WebhookURL))
		if u, err := url.Parse(task.WebhookURL); err == nil {
			for _, vals := range u.Query() {
				for _, v := range vals {
					if len(v) >= 6 {
						repl(v)
					}
				}
			}
			if u.User != nil {
				if pw, ok := u.User.Password(); ok {
					repl(pw)
				}
			}
		}
	}
	for _, line := range strings.Split(task.WebhookHeaders, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, val, ok := strings.Cut(line, ":"); ok {
			repl(val)
		}
	}
	return out
}

// normalizeDomain validates and canonicalizes a DNS domain name.
func normalizeDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if d == "" {
		return "", fmt.Errorf("域名不能为空")
	}
	if strings.ContainsAny(d, " \t\r\n/:?#") {
		return "", fmt.Errorf("域名格式无效：%s", d)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("请输入完整域名（如 nas.example.com）")
	}
	for i, lbl := range labels {
		if i == 0 && lbl == "*" {
			continue
		}
		if !domainLabelRE.MatchString(lbl) {
			return "", fmt.Errorf("域名标签无效：%s", lbl)
		}
	}
	return d, nil
}

// splitDomain splits a full domain into (zone, rr).
func splitDomain(domain, zoneOverride string) (zone, rr string, err error) {
	d, err := normalizeDomain(domain)
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(zoneOverride) != "" {
		z, zerr := normalizeDomain(zoneOverride)
		if zerr != nil {
			return "", "", fmt.Errorf("根域名格式无效：%w", zerr)
		}
		if d == z {
			return z, "@", nil
		}
		suffix := "." + z
		if !strings.HasSuffix(d, suffix) {
			return "", "", fmt.Errorf("域名 %s 不属于根域名 %s", d, z)
		}
		return z, strings.TrimSuffix(d, suffix), nil
	}
	labels := strings.Split(d, ".")
	keep := 2
	if len(labels) >= 3 {
		tail2 := labels[len(labels)-2] + "." + labels[len(labels)-1]
		if multiTLDs[tail2] {
			keep = 3
		}
	}
	if len(labels) <= keep {
		return d, "@", nil
	}
	zone = strings.Join(labels[len(labels)-keep:], ".")
	rr = strings.Join(labels[:len(labels)-keep], ".")
	return zone, rr, nil
}

// candidateZones yields parent domains from most specific to least specific for Cloudflare lookup.
func candidateZones(domain, zoneOverride string) []string {
	if z := strings.TrimSpace(zoneOverride); z != "" {
		if nz, err := normalizeDomain(z); err == nil {
			return []string{nz}
		}
	}
	d, err := normalizeDomain(domain)
	if err != nil {
		return nil
	}
	labels := strings.Split(d, ".")
	var out []string
	for i := 0; i <= len(labels)-2; i++ {
		if labels[i] == "*" {
			continue
		}
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}
