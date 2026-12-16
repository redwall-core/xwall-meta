package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	icontext "github.com/metacubex/mihomo/context"
)

type fakeTunnelConn struct {
	N.ExtendedConn
	chain C.Chain
}

func (c *fakeTunnelConn) Chains() C.Chain                  { return c.chain }
func (c *fakeTunnelConn) ProviderChains() C.Chain          { return nil }
func (c *fakeTunnelConn) AppendToChains(a C.ProxyAdapter)  { c.chain = append(c.chain, a.Name()) }
func (c *fakeTunnelConn) RemoteDestination() string        { return "example.com" }

type fakeTunnelProxy struct {
	name      string
	typ       C.AdapterType
	addr      string
	inner     C.Proxy
	dialDelay time.Duration
	attempts  atomic.Int32
}

func (p *fakeTunnelProxy) Name() string                                                 { return p.name }
func (p *fakeTunnelProxy) Type() C.AdapterType                                          { return p.typ }
func (p *fakeTunnelProxy) Addr() string                                                 { return p.addr }
func (p *fakeTunnelProxy) SupportUDP() bool                                             { return true }
func (p *fakeTunnelProxy) ProxyInfo() C.ProxyInfo                                       { return C.ProxyInfo{} }
func (p *fakeTunnelProxy) MarshalJSON() ([]byte, error)                                 { return []byte("{}"), nil }
func (p *fakeTunnelProxy) SupportUOT() bool                                             { return false }
func (p *fakeTunnelProxy) IsL3Protocol(*C.Metadata) bool                                { return false }
func (p *fakeTunnelProxy) Close() error                                                 { return nil }
func (p *fakeTunnelProxy) Adapter() C.ProxyAdapter                                      { return p }
func (p *fakeTunnelProxy) AliveForTestUrl(string) bool                                  { return true }
func (p *fakeTunnelProxy) DelayHistory() []C.DelayHistory                               { return nil }
func (p *fakeTunnelProxy) ExtraDelayHistories() map[string]C.ProxyState                 { return nil }
func (p *fakeTunnelProxy) LastDelayForTestUrl(string) uint16                            { return 1 }
func (p *fakeTunnelProxy) URLTest(context.Context, string, utils.IntRanges[uint16]) (uint16, error) {
	return 1, nil
}
func (p *fakeTunnelProxy) Unwrap(*C.Metadata, bool) C.Proxy { return p.inner }
func (p *fakeTunnelProxy) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, C.ErrNotSupport
}

func (p *fakeTunnelProxy) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if p.inner != nil {
		return p.inner.DialContext(ctx, metadata)
	}
	p.attempts.Add(1)
	if p.dialDelay > 0 {
		timer := time.NewTimer(p.dialDelay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		}
	}
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		_, _ = io.Copy(c2, c2)
	}()
	return &fakeTunnelConn{
		ExtendedConn: N.NewExtendedConn(c1),
		chain:        C.Chain{p.name},
	}, nil
}

func TestDialTimeoutForProxy(t *testing.T) {
	meta := &C.Metadata{Host: "example.com", DstPort: 443, NetWork: C.TCP}

	direct := &fakeTunnelProxy{name: "DIRECT", typ: C.Direct}
	if got := dialTimeoutForProxy(direct, meta, C.DefaultTCPTimeout); got != C.DefaultTCPTimeout {
		t.Fatalf("direct timeout = %v, want %v", got, C.DefaultTCPTimeout)
	}

	xwallH2 := &fakeTunnelProxy{name: "xwall-h2", typ: C.Xwall, addr: "edge.example.com:443"}
	if got := dialTimeoutForProxy(xwallH2, meta, C.DefaultTCPTimeout); got != C.DefaultTCPTimeout {
		t.Fatalf("xwall h2 timeout = %v, want %v", got, C.DefaultTCPTimeout)
	}

	xwallXDrop := &fakeTunnelProxy{name: "xwall-xdrop", typ: C.Xwall, addr: "xdrop:s3"}
	if got := dialTimeoutForProxy(xwallXDrop, meta, C.DefaultTCPTimeout); got != xdropDialTimeout {
		t.Fatalf("xwall xdrop timeout = %v, want %v", got, xdropDialTimeout)
	}

	selector := &fakeTunnelProxy{name: "PROXY", typ: C.Selector, inner: xwallXDrop}
	if got := dialTimeoutForProxy(selector, meta, C.DefaultTCPTimeout); got != xdropDialTimeout {
		t.Fatalf("selector->xdrop timeout = %v, want %v", got, xdropDialTimeout)
	}
}

func TestHandleTCPConnXDropSlowColdStartSucceedsFirstAttempt(t *testing.T) {
	prevMode := Mode()
	prevProxies := Proxies()
	prevProviders := Providers()
	prevStatus := Status()
	defer func() {
		status.Store(prevStatus)
		SetMode(prevMode)
		UpdateProxies(prevProxies, prevProviders)
	}()

	status.Store(Running)
	SetMode(Global)

	slowXDrop := &fakeTunnelProxy{
		name:      "xdrop-slow",
		typ:       C.Xwall,
		addr:      "xdrop:s3",
		dialDelay: 7 * time.Second,
	}
	selector := &fakeTunnelProxy{
		name:  "GLOBAL",
		typ:   C.Selector,
		inner: slowXDrop,
	}
	UpdateProxies(map[string]C.Proxy{
		"GLOBAL":     selector,
		"xdrop-slow": slowXDrop,
	}, map[string]P.ProxyProvider{})

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	meta := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.SOCKS5,
		Host:    "example.com",
		DstPort: 443,
	}
	connCtx := icontext.NewConnContext(serverConn, meta)

	done := make(chan struct{})
	go func() {
		defer close(done)
		handleTCPConn(connCtx)
	}()

	payload := []byte("hello-xdrop-cold-start")
	_ = clientConn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := clientConn.Write(payload); err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(clientConn, buf); err != nil {
		t.Fatalf("client read failed (expected 7s cold-start to succeed without 5s deadline exceeded): %v", err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("echoed payload = %q, want %q", string(buf), string(payload))
	}
	_ = clientConn.Close()
	<-done

	if got := slowXDrop.attempts.Load(); got != 1 {
		t.Fatalf("dial attempts = %d, want 1 (must succeed on first attempt)", got)
	}
}

type stubPermanentErr struct{ msg string }

func (e stubPermanentErr) Error() string   { return e.msg }
func (e stubPermanentErr) Permanent() bool { return true }

func TestRetryStopsImmediatelyOnPermanentAuthError(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"permanent_interface", stubPermanentErr{msg: "custom permanent failure"}},
		{"xwall_permanent", errors.New("xwall carrier: permanent transport error: pin mismatch")},
		{"xwall_auth_rejected", errors.New("xwall carrier: authentication rejected")},
		{"xwall_http_404", errors.New("xwall h2: server rejected link with HTTP 404")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var attempts atomic.Int32
			start := time.Now()
			_, err := retry(ctx, func(context.Context) (int, error) {
				attempts.Add(1)
				return 0, tc.err
			}, nil)
			elapsed := time.Since(start)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if got := attempts.Load(); got != 1 {
				t.Fatalf("attempts = %d, want 1 (should stop retrying immediately)", got)
			}
			if elapsed > 200*time.Millisecond {
				t.Fatalf("elapsed = %v, want < 200ms", elapsed)
			}
		})
	}

	// Verify transient errors still retry as before.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var attempts atomic.Int32
	v, err := retry(ctx, func(context.Context) (int, error) {
		if attempts.Add(1) < 2 {
			return 0, errors.New("transient connection reset")
		}
		return 42, nil
	}, nil)
	if err != nil || v != 42 || attempts.Load() != 2 {
		t.Fatalf("transient retry: v=%d err=%v attempts=%d, want 42 / nil / 2", v, err, attempts.Load())
	}
}
