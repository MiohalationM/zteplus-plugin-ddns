package applet

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func startMockDNSServer(t *testing.T, answers map[string]net.IP) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock dns: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var queries atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			queries.Add(1)
			pkt := buf[:n]
			if len(pkt) < 12 {
				continue
			}
			name, end, ok := parseTestQName(pkt, 12)
			if !ok || end+4 > len(pkt) {
				continue
			}
			qtype := binary.BigEndian.Uint16(pkt[end : end+2])
			qEnd := end + 4
			resp := make([]byte, 0, qEnd+16)
			resp = append(resp, pkt[:2]...)
			resp = append(resp, 0x81, 0x80) // QR=1, RD=1, RA=1, NOERROR
			resp = append(resp, 0x00, 0x01) // QDCOUNT=1
			var ip4 net.IP
			if qtype == 1 {
				if ip := answers[name]; ip != nil {
					ip4 = ip.To4()
				}
			}
			if ip4 != nil {
				resp = append(resp, 0x00, 0x01) // ANCOUNT=1
			} else {
				resp = append(resp, 0x00, 0x00) // ANCOUNT=0
			}
			resp = append(resp, 0x00, 0x00, 0x00, 0x00) // NSCOUNT=0, ARCOUNT=0
			resp = append(resp, pkt[12:qEnd]...)
			if ip4 != nil {
				resp = append(resp, 0xc0, 0x0c)             // compression pointer to QNAME
				resp = append(resp, 0x00, 0x01, 0x00, 0x01) // TYPE=A, CLASS=IN
				resp = append(resp, 0x00, 0x00, 0x00, 0x3c) // TTL=60
				resp = append(resp, 0x00, 0x04)             // RDLENGTH=4
				resp = append(resp, ip4...)
			}
			_, _ = pc.WriteTo(resp, peer)
		}
	}()
	return pc.LocalAddr().String(), &queries
}

func parseTestQName(pkt []byte, off int) (string, int, bool) {
	var out []byte
	for {
		if off >= len(pkt) {
			return "", 0, false
		}
		l := int(pkt[off])
		off++
		if l == 0 {
			return string(out), off, true
		}
		if off+l > len(pkt) {
			return "", 0, false
		}
		if len(out) > 0 {
			out = append(out, '.')
		}
		out = append(out, pkt[off:off+l]...)
		off += l
	}
}

func TestLoopbackDNSPortEnv(t *testing.T) {
	t.Setenv("RPKG_DNS_PORT", "")
	if got := loopbackDNSPort(); got != defaultLoopbackDNSPortNum {
		t.Fatalf("empty RPKG_DNS_PORT = %d, want %d", got, defaultLoopbackDNSPortNum)
	}
	t.Setenv("RPKG_DNS_PORT", "2054")
	if got := loopbackDNSPort(); got != 2054 {
		t.Fatalf("valid RPKG_DNS_PORT = %d, want 2054", got)
	}
	for _, bad := range []string{"0", "65536", "abc", "-1"} {
		t.Setenv("RPKG_DNS_PORT", bad)
		if got := loopbackDNSPort(); got != defaultLoopbackDNSPortNum {
			t.Fatalf("invalid RPKG_DNS_PORT=%q -> %d, want %d", bad, got, defaultLoopbackDNSPortNum)
		}
	}
}

func TestDialTCPWithLoopbackDNSFallback(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	dnsAddr, queries := startMockDNSServer(t, map[string]net.IP{
		"coldboot.example": net.ParseIP("127.0.0.1"),
	})

	// 1. Primary dial succeeds -> never queries fallback DNS.
	var primaryCalls int
	c, err := dialTCPWithLoopbackDNSFallback(context.Background(), "tcp4", ln.Addr().String(), func(ctx context.Context, network, addr string) (net.Conn, error) {
		primaryCalls++
		return defaultTCPDial(ctx, network, addr)
	}, dnsAddr)
	if err != nil {
		t.Fatalf("primary success failed: %v", err)
	}
	_ = c.Close()
	if primaryCalls != 1 || queries.Load() != 0 {
		t.Fatalf("expected 1 primary call and 0 DNS queries, got %d / %d", primaryCalls, queries.Load())
	}

	// 2. Literal IP and localhost failures skip DNS fallback.
	for _, skipAddr := range []string{"127.0.0.1:" + port, "[::1]:" + port, "localhost:" + port} {
		before := queries.Load()
		_, err := dialTCPWithLoopbackDNSFallback(context.Background(), "tcp", skipAddr, func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("refused")
		}, dnsAddr)
		if err == nil {
			t.Fatalf("expected error for %s", skipAddr)
		}
		if queries.Load() != before {
			t.Fatalf("expected DNS fallback skipped for %s", skipAddr)
		}
	}

	// 3. Canceled context skips DNS fallback.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	before := queries.Load()
	_, err = dialTCPWithLoopbackDNSFallback(cctx, "tcp4", "coldboot.example:"+port, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("resolver down")
	}, dnsAddr)
	if err == nil || queries.Load() != before {
		t.Fatalf("expected canceled ctx to skip fallback: err=%v queries=%d->%d", err, before, queries.Load())
	}

	// 4. Hostname primary failure falls back to loopback DNS and connects cleanly.
	before = queries.Load()
	conn, err := dialTCPWithLoopbackDNSFallback(context.Background(), "tcp4", "coldboot.example:"+port, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("lookup coldboot.example on [::1]:53: connection refused")
	}, dnsAddr)
	if err != nil {
		t.Fatalf("expected fallback dial to succeed: %v", err)
	}
	_ = conn.Close()
	if queries.Load() <= before {
		t.Fatalf("expected mock DNS to be queried on fallback")
	}

	// 5. Silently hanging primary lookup is bounded to min(remaining/2, 2s) so fallback succeeds within deadline.
	hangCtx, hangCancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer hangCancel()
	before = queries.Load()
	start := time.Now()
	conn, err = dialTCPWithLoopbackDNSFallback(hangCtx, "tcp4", "coldboot.example:"+port, func(pctx context.Context, _ string, _ string) (net.Conn, error) {
		<-pctx.Done()
		return nil, pctx.Err()
	}, dnsAddr)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected fallback to succeed after hanging primary lookup: %v (elapsed=%v)", err, elapsed)
	}
	_ = conn.Close()
	if queries.Load() <= before {
		t.Fatalf("expected mock DNS query after primary timeout")
	}
	if elapsed >= 380*time.Millisecond {
		t.Fatalf("expected bounded primary lookup leaving headroom, elapsed=%v", elapsed)
	}

	// 6. Incompatible IP family (tcp6 against IPv4-only answer) fails cleanly without dialing IPv4.
	_, err = dialTCPWithLoopbackDNSFallback(context.Background(), "tcp6", "coldboot.example:"+port, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("resolver down")
	}, dnsAddr)
	if err == nil {
		t.Fatal("expected tcp6 to reject IPv4-only loopback DNS answer")
	}

	// 7. ProviderConfig default client reuses fallback-enabled transport.
	cl := ProviderConfig{}.client()
	if cl == nil || cl.Timeout != httpTimeout {
		t.Fatalf("unexpected default client: %+v", cl)
	}
	tr, ok := cl.Transport.(*http.Transport)
	if !ok || tr.DialContext == nil {
		t.Fatalf("expected custom DialContext on default outbound transport")
	}
	if cl2 := (ProviderConfig{}).client(); cl2 != cl {
		t.Fatalf("expected shared pooled default outbound HTTP client")
	}
}

func TestFallbackRootCAsAndNetErrClassify(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	caPath := filepath.Join(t.TempDir(), "ca-certificates.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatalf("write test ca: %v", err)
	}

	// Without fallback CA and without SSL_CERT_FILE, self-signed TLS fails and classifies cleanly.
	t.Setenv("SSL_CERT_FILE", "")
	plainClient := newOutboundHTTPClient(filepath.Join(t.TempDir(), "nonexistent.crt"))
	_, err := plainClient.Get(srv.URL)
	if err == nil {
		t.Fatal("expected TLS failure without fallback CA")
	}
	if got := classifyNetErr(err); got != "TLS 证书校验失败" {
		t.Fatalf("classifyNetErr(tls) = %q, want TLS 证书校验失败 (err=%v)", got, err)
	}

	// With fallback CA bundle, TLS succeeds without relying on system /etc/ssl.
	caClient := newOutboundHTTPClient(caPath)
	resp, err := caClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected TLS success with fallback CA: %v", err)
	}
	_ = resp.Body.Close()

	// When host injects SSL_CERT_FILE, fallback RootCAs stays nil so Go uses SSL_CERT_FILE.
	t.Setenv("SSL_CERT_FILE", caPath)
	if pool := loadFallbackRootCAs(caPath); pool != nil {
		t.Fatal("expected loadFallbackRootCAs to defer when SSL_CERT_FILE is set")
	}

	// Error classifier covers common router failure modes without leaking raw strings.
	cases := []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "连接超时"},
		{&net.DNSError{Err: "no such host", Name: "api.cloudflare.com"}, "DNS 解析失败"},
		{x509.UnknownAuthorityError{}, "TLS 证书校验失败"},
		{io.EOF, "连接意外中断"},
		{errors.New("dial tcp 1.1.1.1:443: connect: connection refused"), "连接被拒绝"},
	}
	for _, tc := range cases {
		if got := classifyNetErr(tc.err); got != tc.want {
			t.Fatalf("classifyNetErr(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
	if msg := formatNetErr("连接 Cloudflare 接口失败", x509.UnknownAuthorityError{}).Error(); !strings.Contains(msg, "TLS 证书校验失败") {
		t.Fatalf("unexpected formatted message: %q", msg)
	}
}
