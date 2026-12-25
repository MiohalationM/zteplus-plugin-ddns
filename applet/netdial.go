package applet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultLoopbackDNSPortNum = 1054
	defaultDialTimeout        = 10 * time.Second
	maxPrimaryDialBudget      = 2 * time.Second
	loopbackDNSTimeout        = 3 * time.Second
	maxCABundleBytes          = 2 << 20
	defaultHostCAFile         = "/Plugin/zteplus/config/ca-certificates.crt"
)

var (
	outboundClientOnce sync.Once
	outboundHTTPClient *http.Client
)

type dialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func defaultTCPDial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{
		Timeout:   defaultDialTimeout,
		KeepAlive: 30 * time.Second,
	}
	return d.DialContext(ctx, network, addr)
}

func loopbackDNSPort() int {
	v := strings.TrimSpace(os.Getenv("RPKG_DNS_PORT"))
	if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
		return p
	}
	return defaultLoopbackDNSPortNum
}

func loopbackDNSAddr() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(loopbackDNSPort()))
}

func isLiteralOrLocalHost(host string) bool {
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	return strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil
}

func ipMatchesNetwork(ip net.IP, network string) bool {
	switch network {
	case "tcp4":
		return ip.To4() != nil
	case "tcp6":
		return ip.To4() == nil && ip.To16() != nil
	default:
		return true
	}
}

func remainingBudget(ctx context.Context, fallback time.Duration) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		return time.Until(dl)
	}
	return fallback
}

// dialTCPWithLoopbackDNSFallback dials addr using primaryDial first.
// On cold boot when /etc/resolv.conf points to an unavailable or silently hanging resolver
// (e.g. [::1]:53 or blackholed UDP:53), primary lookup is bounded to min(remaining/2, 2s) so
// hostname lookups fall back to ZTEPlus's local loopback DNS (127.0.0.1:$RPKG_DNS_PORT, default 1054).
func dialTCPWithLoopbackDNSFallback(ctx context.Context, network, addr string, primaryDial dialContextFunc, dnsAddr string) (net.Conn, error) {
	if primaryDial == nil {
		primaryDial = defaultTCPDial
	}
	host, port, splitErr := net.SplitHostPort(addr)
	canFallback := splitErr == nil && host != "" && !isLiteralOrLocalHost(host) && strings.TrimSpace(dnsAddr) != ""

	var (
		conn       net.Conn
		primaryErr error
	)
	if canFallback {
		rem := remainingBudget(ctx, defaultDialTimeout)
		if rem <= 0 {
			return nil, context.DeadlineExceeded
		}
		primaryBudget := min(rem/2, maxPrimaryDialBudget)
		if primaryBudget <= 0 {
			primaryBudget = rem
		}
		primaryCtx, primaryCancel := context.WithTimeout(ctx, primaryBudget)
		conn, primaryErr = primaryDial(primaryCtx, network, addr)
		primaryCancel()
	} else {
		conn, primaryErr = primaryDial(ctx, network, addr)
	}
	if primaryErr == nil {
		return conn, nil
	}
	if !canFallback || ctx.Err() != nil {
		return nil, primaryErr
	}

	rem := remainingBudget(ctx, defaultDialTimeout)
	if rem <= 0 {
		return nil, primaryErr
	}
	dnsBudget := min(rem/2, loopbackDNSTimeout)
	if dnsBudget <= 0 {
		dnsBudget = rem
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(rctx context.Context, rnet, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: dnsBudget}
			switch rnet {
			case "tcp", "tcp4", "tcp6":
				rnet = "tcp4"
			default:
				rnet = "udp4"
			}
			return d.DialContext(rctx, rnet, dnsAddr)
		},
	}

	lookupCtx, cancel := context.WithTimeout(ctx, dnsBudget)
	ips, lookupErr := resolver.LookupIPAddr(lookupCtx, host)
	cancel()
	if lookupErr != nil || len(ips) == 0 {
		if lookupErr != nil {
			return nil, fmt.Errorf("%w (loopback DNS %s lookup failed: %v)", primaryErr, dnsAddr, lookupErr)
		}
		return nil, fmt.Errorf("%w (loopback DNS %s returned no addresses)", primaryErr, dnsAddr)
	}

	matching := make([]net.IPAddr, 0, len(ips))
	for _, ip := range ips {
		if ipMatchesNetwork(ip.IP, network) {
			matching = append(matching, ip)
		}
	}
	if len(matching) == 0 {
		return nil, fmt.Errorf("%w (loopback DNS %s returned no compatible addresses for %s)", primaryErr, dnsAddr, network)
	}

	var (
		d       = net.Dialer{KeepAlive: 30 * time.Second}
		lastErr error
	)
	for i, ip := range matching {
		if ctx.Err() != nil {
			break
		}
		rem = remainingBudget(ctx, defaultDialTimeout)
		if rem <= 0 {
			lastErr = context.DeadlineExceeded
			break
		}
		left := time.Duration(len(matching) - i)
		attemptBudget := min(defaultDialTimeout, rem/left)
		if attemptBudget <= 0 {
			attemptBudget = rem
		}
		dialCtx, dialCancel := context.WithTimeout(ctx, attemptBudget)
		c, err := d.DialContext(dialCtx, network, net.JoinHostPort(ip.String(), port))
		dialCancel()
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%w (loopback DNS %s fallback dial failed: %v)", primaryErr, dnsAddr, lastErr)
	}
	return nil, primaryErr
}

func dialOutboundWithFallback(ctx context.Context, network, addr string) (net.Conn, error) {
	return dialTCPWithLoopbackDNSFallback(ctx, network, addr, defaultTCPDial, loopbackDNSAddr())
}

func defaultCACandidates() []string {
	var paths []string
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		paths = append(paths, p)
	}
	for _, envKey := range []string{"RPKG_PKG_DIR", "RPKG_DATA_DIR"} {
		if dir := strings.TrimSpace(os.Getenv(envKey)); dir != "" {
			// Standard layout: <hostRoot>/plugins/<id> or <hostRoot>/data/<id>.
			hostRoot := filepath.Dir(filepath.Dir(filepath.Clean(dir)))
			if hostRoot != "" && hostRoot != "." && hostRoot != string(filepath.Separator) {
				add(filepath.Join(hostRoot, "config", "ca-certificates.crt"))
			}
		}
	}
	add(defaultHostCAFile)
	return paths
}

// loadFallbackRootCAs appends ZTEPlus's bundled Mozilla CA store when SSL_CERT_FILE
// is unset (ZTEPlus v2.0–v2.3.0 hosts) so stock routers missing /etc/ssl or modern
// roots (e.g. GTS Root R4 for Cloudflare WE1) verify TLS cleanly.
func loadFallbackRootCAs(candidates ...string) *x509.CertPool {
	if strings.TrimSpace(os.Getenv("SSL_CERT_FILE")) != "" {
		return nil
	}
	if len(candidates) == 0 {
		candidates = defaultCACandidates()
	}
	for _, path := range candidates {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		info, statErr := f.Stat()
		if statErr != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
			_ = f.Close()
			continue
		}
		pemBytes, readErr := io.ReadAll(io.LimitReader(f, maxCABundleBytes))
		_ = f.Close()
		if readErr != nil || len(pemBytes) == 0 {
			continue
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if pool.AppendCertsFromPEM(pemBytes) {
			return pool
		}
	}
	return nil
}

func classifyNetErr(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "连接超时"
	}
	var (
		unknownAuth x509.UnknownAuthorityError
		certInvalid x509.CertificateInvalidError
		hostErr     x509.HostnameError
		sysRootsErr x509.SystemRootsError
		certVerify  *tls.CertificateVerificationError
		dnsErr      *net.DNSError
		netErr      net.Error
	)
	if errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) || errors.As(err, &sysRootsErr) ||
		errors.As(err, &certVerify) {
		return "TLS 证书校验失败"
	}
	if errors.As(err, &dnsErr) {
		return "DNS 解析失败"
	}
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "连接超时"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "连接意外中断"
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "x509:") || strings.Contains(lower, "tls:") || strings.Contains(lower, "certificate"):
		return "TLS 证书校验失败"
	case strings.Contains(lower, "connection refused"):
		return "连接被拒绝"
	case strings.Contains(lower, "network is unreachable") || strings.Contains(lower, "no route to host"):
		return "网络不可达"
	case strings.Contains(lower, "connection reset"):
		return "连接被对端重置"
	}
	return ""
}

func formatNetErr(prefix string, err error) error {
	if reason := classifyNetErr(err); reason != "" {
		return fmt.Errorf("%s（%s）", prefix, reason)
	}
	return errors.New(prefix)
}

func newOutboundHTTPClient(caCandidates ...string) *http.Client {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.DialContext = dialOutboundWithFallback
	if pool := loadFallbackRootCAs(caCandidates...); pool != nil {
		var tlsCfg *tls.Config
		if tr.TLSClientConfig != nil {
			tlsCfg = tr.TLSClientConfig.Clone()
		} else {
			tlsCfg = &tls.Config{}
		}
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		tlsCfg.RootCAs = pool
		tr.TLSClientConfig = tlsCfg
	}
	return &http.Client{
		Timeout:   httpTimeout,
		Transport: tr,
	}
}

func defaultOutboundHTTPClient() *http.Client {
	outboundClientOnce.Do(func() {
		outboundHTTPClient = newOutboundHTTPClient()
	})
	return outboundHTTPClient
}
