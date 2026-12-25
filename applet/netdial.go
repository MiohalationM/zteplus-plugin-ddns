package applet

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultLoopbackDNSPortNum = 1054
	loopbackDNSTimeout        = 3 * time.Second
)

var (
	outboundClientOnce sync.Once
	outboundHTTPClient *http.Client
)

type dialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func defaultTCPDial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{
		Timeout:   10 * time.Second,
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

// dialTCPWithLoopbackDNSFallback dials addr using primaryDial first.
// On cold boot when /etc/resolv.conf points to an unavailable resolver (e.g. [::1]:53),
// hostname lookups fall back to ZTEPlus's local loopback DNS (127.0.0.1:$RPKG_DNS_PORT, default 1054).
func dialTCPWithLoopbackDNSFallback(ctx context.Context, network, addr string, primaryDial dialContextFunc, dnsAddr string) (net.Conn, error) {
	if primaryDial == nil {
		primaryDial = defaultTCPDial
	}
	conn, primaryErr := primaryDial(ctx, network, addr)
	if primaryErr == nil {
		return conn, nil
	}
	if ctx.Err() != nil {
		return nil, primaryErr
	}
	host, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || host == "" || isLiteralOrLocalHost(host) || strings.TrimSpace(dnsAddr) == "" {
		return nil, primaryErr
	}

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(rctx context.Context, rnet, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: loopbackDNSTimeout}
			switch rnet {
			case "tcp", "tcp4", "tcp6":
				rnet = "tcp4"
			default:
				rnet = "udp4"
			}
			return d.DialContext(rctx, rnet, dnsAddr)
		},
	}

	lookupCtx, cancel := context.WithTimeout(ctx, loopbackDNSTimeout)
	ips, lookupErr := resolver.LookupIPAddr(lookupCtx, host)
	cancel()
	if lookupErr != nil || len(ips) == 0 {
		if lookupErr != nil {
			return nil, fmt.Errorf("%w (loopback DNS %s lookup failed: %v)", primaryErr, dnsAddr, lookupErr)
		}
		return nil, fmt.Errorf("%w (loopback DNS %s returned no addresses)", primaryErr, dnsAddr)
	}

	var (
		d       = net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		lastErr error
	)
	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		if !ipMatchesNetwork(ip.IP, network) {
			continue
		}
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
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

func defaultOutboundHTTPClient() *http.Client {
	outboundClientOnce.Do(func() {
		var tr *http.Transport
		if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
			tr = base.Clone()
		} else {
			tr = &http.Transport{}
		}
		tr.DialContext = dialOutboundWithFallback
		outboundHTTPClient = &http.Client{
			Timeout:   httpTimeout,
			Transport: tr,
		}
	})
	return outboundHTTPClient
}
