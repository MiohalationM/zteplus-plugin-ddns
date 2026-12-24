package applet

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
)

var (
	privateV4Prefixes = mustPrefixes(
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
	)
	nonGlobalV6Prefixes = mustPrefixes(
		"::/128",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
		"2001:db8::/32",
		"64:ff9b::/96",
		"100::/64",
	)
	defaultIPv4URLs = []string{
		"https://4.ipw.cn",
		"https://api-ipv4.ip.sb/ip",
		"https://ipv4.icanhazip.com",
	}
	defaultIPv6URLs = []string{
		"https://6.ipw.cn",
		"https://api-ipv6.ip.sb/ip",
		"https://ipv6.icanhazip.com",
	}
)

func mustPrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func isPublicIPv4(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is4() {
		return false
	}
	for _, p := range privateV4Prefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func isGlobalIPv6(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is6() || addr.Is4In6() {
		return false
	}
	if !addr.IsGlobalUnicast() {
		return false
	}
	for _, p := range nonGlobalV6Prefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func isValidPublicIP(addr netip.Addr, recordType string) bool {
	if recordType == "A" {
		return isPublicIPv4(addr)
	}
	if recordType == "AAAA" {
		return isGlobalIPv6(addr)
	}
	return false
}

func equalIP(a, b string) bool {
	pa, erra := netip.ParseAddr(strings.TrimSpace(a))
	pb, errb := netip.ParseAddr(strings.TrimSpace(b))
	if erra == nil && errb == nil {
		return pa.Unmap() == pb.Unmap()
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func shouldSkipAutoInterface(name string) bool {
	l := strings.ToLower(name)
	if l == "lo" {
		return true
	}
	for _, p := range []string{"docker", "veth", "tun", "tap", "utun", "wg", "virbr", "tailscale"} {
		if l == p || strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

func ifacePriority(name string, preferLANPrefix bool) int {
	l := strings.ToLower(name)
	lanBridge := strings.ToLower(strings.TrimSpace(os.Getenv("RPKG_LAN_BRIDGE")))
	if preferLANPrefix {
		switch {
		case (lanBridge != "" && l == lanBridge) || l == "br0" || l == "br-lan":
			return 0
		case strings.HasPrefix(l, "br"):
			return 1
		case strings.HasPrefix(l, "ppp"):
			return 2
		case strings.HasPrefix(l, "eth") || strings.HasPrefix(l, "wan") || strings.HasPrefix(l, "nas"):
			return 3
		default:
			return 4
		}
	}
	switch {
	case strings.HasPrefix(l, "ppp"):
		return 0
	case strings.HasPrefix(l, "wan") || strings.HasPrefix(l, "nas"):
		return 1
	case strings.HasPrefix(l, "eth"):
		return 2
	case (lanBridge != "" && l == lanBridge) || l == "br0" || l == "br-lan":
		return 3
	default:
		return 4
	}
}

func prefix64String(addr netip.Addr) string {
	b := addr.As16()
	for i := 8; i < 16; i++ {
		b[i] = 0
	}
	p := netip.PrefixFrom(netip.AddrFrom16(b), 64)
	return p.String()
}

// netSnapshot is the interface-reading seam for offline tests.
type netSnapshot struct {
	listInterfaces func() ([]InterfaceInfo, error)
}

func defaultNetSnapshot() netSnapshot {
	return netSnapshot{listInterfaces: readLocalInterfaces}
}

func readLocalInterfaces() ([]InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []InterfaceInfo
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if shouldSkipAutoInterface(ifi.Name) {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		info := InterfaceInfo{
			Name:         ifi.Name,
			Up:           ifi.Flags&net.FlagUp != 0,
			IPv4:         []string{},
			IPv6:         []string{},
			IPv6Prefixes: []string{},
		}
		seenV4 := map[string]bool{}
		seenV6 := map[string]bool{}
		seenPfx := map[string]bool{}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if isPublicIPv4(addr) {
				s := addr.String()
				if !seenV4[s] {
					seenV4[s] = true
					info.IPv4 = append(info.IPv4, s)
				}
			} else if isGlobalIPv6(addr) {
				s := addr.String()
				if !seenV6[s] {
					seenV6[s] = true
					info.IPv6 = append(info.IPv6, s)
				}
				pfx := prefix64String(addr)
				if !seenPfx[pfx] {
					seenPfx[pfx] = true
					info.IPv6Prefixes = append(info.IPv6Prefixes, pfx)
				}
			}
		}
		if info.Up || len(info.IPv4) > 0 || len(info.IPv6) > 0 {
			out = append(out, info)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		pi := ifacePriority(out[i].Name, false)
		pj := ifacePriority(out[j].Name, false)
		if pi != pj {
			return pi < pj
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func summarizeInterfaces(ifaces []InterfaceInfo) (pubV4, v6Prefix string) {
	for _, ifi := range ifaces {
		if pubV4 == "" && len(ifi.IPv4) > 0 {
			pubV4 = ifi.IPv4[0]
		}
	}
	ranked := make([]InterfaceInfo, len(ifaces))
	copy(ranked, ifaces)
	sort.SliceStable(ranked, func(i, j int) bool {
		return ifacePriority(ranked[i].Name, true) < ifacePriority(ranked[j].Name, true)
	})
	for _, ifi := range ranked {
		if len(ifi.IPv6Prefixes) > 0 {
			v6Prefix = ifi.IPv6Prefixes[0]
			break
		}
	}
	return pubV4, v6Prefix
}

// composeIPv6 combines the upper 64 bits of prefixStr with the lower 64 bits of suffixRaw.
func composeIPv6(prefixStr, suffixRaw string) (string, error) {
	var pfxAddr netip.Addr
	if p, err := netip.ParsePrefix(strings.TrimSpace(prefixStr)); err == nil {
		pfxAddr = p.Addr()
	} else if a, err := netip.ParseAddr(strings.TrimSpace(prefixStr)); err == nil {
		pfxAddr = a
	} else {
		return "", fmt.Errorf("无效的 IPv6 前缀：%s", prefixStr)
	}
	if !isGlobalIPv6(pfxAddr) {
		return "", fmt.Errorf("前缀不是公网单播 IPv6：%s", prefixStr)
	}

	raw := strings.TrimSpace(suffixRaw)
	if raw == "" {
		return "", fmt.Errorf("IPv6 设备后缀不能为空")
	}
	if strings.Contains(raw, "/") {
		return "", fmt.Errorf("IPv6 后缀不应包含掩码长度：%s", raw)
	}
	if strings.Contains(raw, ".") {
		return "", fmt.Errorf("IPv6 后缀不能是 IPv4 地址：%s", raw)
	}
	candidate := raw
	if !strings.Contains(raw, "::") {
		groups := strings.Split(raw, ":")
		if len(groups) >= 1 && len(groups) <= 4 {
			candidate = "::" + raw
		}
	}
	sufAddr, err := netip.ParseAddr(candidate)
	if err != nil || !sufAddr.Is6() || sufAddr.Is4In6() {
		return "", fmt.Errorf("无效的 IPv6 设备后缀：%s（示例：::1a2b:3c4d:5e6f:7890）", raw)
	}
	sufBytes := sufAddr.As16()
	// Ensure the low 64 bits are not all zero (network/subnet-router address).
	allZero := true
	for i := 8; i < 16; i++ {
		if sufBytes[i] != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "", fmt.Errorf("IPv6 设备后缀低 64 位不能全为 0")
	}

	pfxBytes := pfxAddr.As16()
	var combined [16]byte
	copy(combined[:8], pfxBytes[:8])
	copy(combined[8:], sufBytes[8:])
	out := netip.AddrFrom16(combined)
	if !isGlobalIPv6(out) {
		return "", fmt.Errorf("拼接后的 IPv6 不是公网单播地址：%s", out.String())
	}
	return out.String(), nil
}

// resolveTaskIP computes the current IP address for a task or preview request.
func resolveTaskIP(ctx context.Context, client *http.Client, snap netSnapshot, recordType, source, ifaceName, ipv6Suffix, ipURL string) (string, string, error) {
	recordType = strings.ToUpper(strings.TrimSpace(recordType))
	if recordType != "A" && recordType != "AAAA" {
		return "", "", fmt.Errorf("不支持的记录类型：%s（仅支持 A 或 AAAA）", recordType)
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = IPSourceInterface
	}
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" {
		ifaceName = "auto"
	}

	switch source {
	case IPSourceInterface:
		ifaces, err := snap.listInterfaces()
		if err != nil {
			return "", "", fmt.Errorf("读取本机网卡失败：%w", err)
		}
		if ifaceName != "auto" {
			for _, ifi := range ifaces {
				if ifi.Name != ifaceName {
					continue
				}
				if recordType == "A" && len(ifi.IPv4) > 0 {
					return ifi.IPv4[0], "网卡 " + ifi.Name, nil
				}
				if recordType == "AAAA" && len(ifi.IPv6) > 0 {
					return ifi.IPv6[0], "网卡 " + ifi.Name, nil
				}
				return "", "", fmt.Errorf("网卡 %s 未检测到公网 %s 地址", ifaceName, recordType)
			}
			return "", "", fmt.Errorf("未找到网卡 %s 或该网卡无公网地址", ifaceName)
		}
		for _, ifi := range ifaces {
			if recordType == "A" && len(ifi.IPv4) > 0 {
				return ifi.IPv4[0], "自动选择网卡 " + ifi.Name, nil
			}
			if recordType == "AAAA" && len(ifi.IPv6) > 0 {
				return ifi.IPv6[0], "自动选择网卡 " + ifi.Name, nil
			}
		}
		return "", "", fmt.Errorf("未在本机网卡上检测到公网 %s 地址", recordType)

	case IPSourceIPv6Pfx:
		if recordType != "AAAA" {
			return "", "", fmt.Errorf("IPv6 动态前缀拼接仅适用于 AAAA 记录")
		}
		ifaces, err := snap.listInterfaces()
		if err != nil {
			return "", "", fmt.Errorf("读取本机网卡失败：%w", err)
		}
		var chosenIface, chosenPrefix string
		if ifaceName != "auto" {
			for _, ifi := range ifaces {
				if ifi.Name == ifaceName && len(ifi.IPv6Prefixes) > 0 {
					chosenIface = ifi.Name
					chosenPrefix = ifi.IPv6Prefixes[0]
					break
				}
			}
			if chosenPrefix == "" {
				return "", "", fmt.Errorf("网卡 %s 未检测到公网 IPv6 /64 前缀", ifaceName)
			}
		} else {
			ranked := make([]InterfaceInfo, len(ifaces))
			copy(ranked, ifaces)
			sort.SliceStable(ranked, func(i, j int) bool {
				return ifacePriority(ranked[i].Name, true) < ifacePriority(ranked[j].Name, true)
			})
			for _, ifi := range ranked {
				if len(ifi.IPv6Prefixes) > 0 {
					chosenIface = ifi.Name
					chosenPrefix = ifi.IPv6Prefixes[0]
					break
				}
			}
			if chosenPrefix == "" {
				return "", "", fmt.Errorf("未在任何网卡检测到公网 IPv6 /64 前缀")
			}
		}
		composed, err := composeIPv6(chosenPrefix, ipv6Suffix)
		if err != nil {
			return "", "", err
		}
		return composed, fmt.Sprintf("网卡 %s 前缀 %s", chosenIface, chosenPrefix), nil

	case IPSourceURL:
		ip, usedURL, err := resolveIPFromURL(ctx, client, recordType, ipURL)
		if err != nil {
			return "", "", err
		}
		return ip, "探测地址 " + maskWebhookURL(usedURL), nil

	default:
		return "", "", fmt.Errorf("不支持的 IP 获取方式：%s", source)
	}
}

func resolveIPFromURL(ctx context.Context, client *http.Client, recordType, rawURL string) (string, string, error) {
	if client == nil {
		client = &http.Client{Timeout: httpTimeout}
	}
	var urls []string
	rawURL = strings.TrimSpace(rawURL)
	if rawURL != "" {
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", "", fmt.Errorf("探测 URL 必须是有效的 http/https 地址")
		}
		urls = []string{rawURL}
	} else if recordType == "A" {
		urls = defaultIPv4URLs
	} else {
		urls = defaultIPv6URLs
	}

	var lastErr error
	for _, target := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			lastErr = fmt.Errorf("构造请求失败")
			continue
		}
		req.Header.Set("User-Agent", "ZTEPlus-DDNS/1.0")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("请求 %s 失败", maskWebhookURL(target))
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("读取 %s 响应失败", maskWebhookURL(target))
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("探测地址 %s 返回 HTTP %d", maskWebhookURL(target), resp.StatusCode)
			continue
		}
		txt := strings.TrimSpace(string(body))
		if idx := strings.IndexByte(txt, '\n'); idx >= 0 {
			txt = strings.TrimSpace(txt[:idx])
		}
		addr, err := netip.ParseAddr(txt)
		if err != nil || !isValidPublicIP(addr.Unmap(), recordType) {
			lastErr = fmt.Errorf("探测地址 %s 未返回有效的公网 %s 地址", maskWebhookURL(target), recordType)
			continue
		}
		return addr.Unmap().String(), target, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("无可用探测地址")
	}
	return "", "", lastErr
}
