package provider

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/component/resource"
	C "github.com/metacubex/mihomo/constant"
	"github.com/redwall-core/xwall/v2/pkg/xwallclient"
)

func newTestXwallProxy(t *testing.T, name string) C.Proxy {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		t.Fatal(err)
	}
	p, err := adapter.ParseProxy(map[string]any{
		"name":       name,
		"type":       "xwall",
		"server":     "edge.example.com",
		"port":       443,
		"psk":        base64.RawURLEncoding.EncodeToString(psk),
		"public-key": base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		"path":       "/provider-evict-test",
	})
	if err != nil {
		t.Fatalf("ParseProxy(%s): %v", name, err)
	}
	return p
}

func assertXwallClosedEventually(t *testing.T, p C.Proxy, label string) {
	t.Helper()
	meta := &C.Metadata{Host: "example.com", DstPort: 443}
	deadline := time.Now().Add(2 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_, err := p.DialContext(ctx, meta)
		cancel()
		if errors.Is(err, xwallclient.ErrClientClosed) {
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("expected %s to be closed, got err=%v", label, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func assertXwallNotClosed(t *testing.T, p C.Proxy, label string) {
	t.Helper()
	meta := &C.Metadata{Host: "example.com", DstPort: 443}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.DialContext(ctx, meta)
	if errors.Is(err, xwallclient.ErrClientClosed) {
		t.Fatalf("%s was unexpectedly closed", label)
	}
}

func TestBaseProviderSetProxiesClosesEvictedXwall(t *testing.T) {
	oldProxy := newTestXwallProxy(t, "evict-a")
	keptProxy := newTestXwallProxy(t, "keep-b")
	newProxy := newTestXwallProxy(t, "new-c")
	defer func() {
		_ = oldProxy.Close()
		_ = keptProxy.Close()
		_ = newProxy.Close()
	}()

	hc := NewHealthCheck([]C.Proxy{}, "", 0, 0, false, nil)
	bp := &baseProvider{
		name:        "test-bp",
		proxies:     []C.Proxy{},
		healthCheck: hc,
	}
	defer func() { _ = bp.Close() }()

	bp.setProxies([]C.Proxy{oldProxy, keptProxy})
	bp.setProxies([]C.Proxy{newProxy, keptProxy})

	assertXwallClosedEventually(t, oldProxy, "evicted xwall proxy")
	assertXwallNotClosed(t, keptProxy, "kept xwall proxy")
	assertXwallNotClosed(t, newProxy, "new xwall proxy")
}

func TestProxySetProviderCloseClosesXwall(t *testing.T) {
	p := newTestXwallProxy(t, "close-a")
	defer func() { _ = p.Close() }()

	hc := NewHealthCheck([]C.Proxy{p}, "", 0, 0, false, nil)
	pd := &proxySetProvider{
		baseProvider: baseProvider{
			name:        "test-set",
			proxies:     []C.Proxy{p},
			healthCheck: hc,
		},
		Fetcher: resource.NewFetcher[[]C.Proxy]("test-set", 0, resource.NewFileVehicle("unused"), nil, func([]byte) ([]C.Proxy, error) {
			return nil, nil
		}, nil),
	}
	wrapper := &ProxySetProvider{pd}

	if err := wrapper.Close(); err != nil {
		t.Fatalf("ProxySetProvider.Close: %v", err)
	}
	assertXwallClosedEventually(t, p, "closed provider xwall proxy")
}

func TestInlineProviderCloseClosesXwall(t *testing.T) {
	p := newTestXwallProxy(t, "inline-close-a")
	defer func() { _ = p.Close() }()

	hc := NewHealthCheck([]C.Proxy{p}, "", 0, 0, false, nil)
	ip := &inlineProvider{
		baseProvider: baseProvider{
			name:        "test-inline",
			proxies:     []C.Proxy{p},
			healthCheck: hc,
		},
		updateAt: time.Now(),
	}
	wrapper := &InlineProvider{ip}

	if err := wrapper.Close(); err != nil {
		t.Fatalf("InlineProvider.Close: %v", err)
	}
	assertXwallClosedEventually(t, p, "closed inline provider xwall proxy")
}
