package executor

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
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
		"path":       "/reload-test-path",
	})
	if err != nil {
		t.Fatalf("ParseProxy(%s): %v", name, err)
	}
	if p.Type() != C.Xwall {
		t.Fatalf("ParseProxy(%s).Type() = %v, want %v", name, p.Type(), C.Xwall)
	}
	if _, isRawXwall := p.Adapter().(*outbound.Xwall); isRawXwall {
		t.Fatalf("ParseProxy(%s) returned unwrapped *outbound.Xwall; expected autoCloseProxyAdapter", name)
	}
	return p
}

func TestUpdateProxiesClosesReplacedXwallOutbounds(t *testing.T) {
	prevProxies := tunnel.Proxies()
	prevProviders := tunnel.Providers()
	defer tunnel.UpdateProxies(prevProxies, prevProviders)

	oldProxy := newTestXwallProxy(t, "node-a")
	keptProxy := newTestXwallProxy(t, "node-b")
	newProxy := newTestXwallProxy(t, "node-a")
	defer func() {
		_ = oldProxy.Close()
		_ = keptProxy.Close()
		_ = newProxy.Close()
	}()

	updateProxies(map[string]C.Proxy{
		"node-a": oldProxy,
		"node-b": keptProxy,
	}, map[string]P.ProxyProvider{})

	// Replace node-a with a new instance while keeping node-b unchanged.
	updateProxies(map[string]C.Proxy{
		"node-a": newProxy,
		"node-b": keptProxy,
	}, map[string]P.ProxyProvider{})

	// Poll until the background goroutine closes the underlying *outbound.Xwall
	// through autoCloseProxyAdapter.
	meta := &C.Metadata{Host: "example.com", DstPort: 443}
	deadline := time.Now().Add(2 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_, err := oldProxy.DialContext(ctx, meta)
		cancel()
		if errors.Is(err, xwallclient.ErrClientClosed) {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("expected replaced Xwall outbound to be closed on updateProxies, got err=%v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Unchanged keptProxy and replacement newProxy must NOT be closed.
	for _, tc := range []struct {
		name string
		p    C.Proxy
	}{
		{name: "kept", p: keptProxy},
		{name: "new", p: newProxy},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := tc.p.DialContext(ctx, meta)
		if errors.Is(err, xwallclient.ErrClientClosed) {
			t.Fatalf("%s Xwall outbound was unexpectedly closed", tc.name)
		}
	}
}

func TestUpdateProxiesClosesReplacedXwallProviderProxies(t *testing.T) {
	prevProxies := tunnel.Proxies()
	prevProviders := tunnel.Providers()
	defer tunnel.UpdateProxies(prevProxies, prevProviders)

	oldProxy := newTestXwallProxy(t, "prov-node-a")
	keptProxy := newTestXwallProxy(t, "prov-node-b")
	newProxy := newTestXwallProxy(t, "prov-node-a")
	defer func() {
		_ = oldProxy.Close()
		_ = keptProxy.Close()
		_ = newProxy.Close()
	}()

	hc1 := provider.NewHealthCheck([]C.Proxy{oldProxy, keptProxy}, "", 0, 0, false, nil)
	prov1, err := provider.NewCompatibleProvider("sub-a", []C.Proxy{oldProxy, keptProxy}, hc1)
	if err != nil {
		t.Fatalf("NewCompatibleProvider(1): %v", err)
	}
	defer func() { _ = prov1.Close() }()

	hc2 := provider.NewHealthCheck([]C.Proxy{newProxy, keptProxy}, "", 0, 0, false, nil)
	prov2, err := provider.NewCompatibleProvider("sub-a", []C.Proxy{newProxy, keptProxy}, hc2)
	if err != nil {
		t.Fatalf("NewCompatibleProvider(2): %v", err)
	}
	defer func() { _ = prov2.Close() }()

	updateProxies(map[string]C.Proxy{}, map[string]P.ProxyProvider{
		"sub-a": prov1,
	})
	updateProxies(map[string]C.Proxy{}, map[string]P.ProxyProvider{
		"sub-a": prov2,
	})

	meta := &C.Metadata{Host: "example.com", DstPort: 443}
	deadline := time.Now().Add(2 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_, err := oldProxy.DialContext(ctx, meta)
		cancel()
		if errors.Is(err, xwallclient.ErrClientClosed) {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("expected replaced provider Xwall outbound to be closed on updateProxies, got err=%v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	for _, tc := range []struct {
		name string
		p    C.Proxy
	}{
		{name: "kept", p: keptProxy},
		{name: "new", p: newProxy},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := tc.p.DialContext(ctx, meta)
		if errors.Is(err, xwallclient.ErrClientClosed) {
			t.Fatalf("%s provider Xwall outbound was unexpectedly closed", tc.name)
		}
	}
}

func TestConcurrentUpdateProxiesAndProxiesNoRace(t *testing.T) {
	prevProxies := tunnel.Proxies()
	prevProviders := tunnel.Providers()
	defer tunnel.UpdateProxies(prevProxies, prevProviders)

	const cycles = 25
	stop := make(chan struct{})
	var readerWG sync.WaitGroup
	for r := 0; r < 8; r++ {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				p := tunnel.Proxies()
				_ = p["node-a"]
				_ = tunnel.Providers()
				_ = tunnel.Tunnel.Proxies()
				_ = tunnel.Tunnel.Providers()
				_ = tunnel.RuleProviders()
				_ = tunnel.Rules()
				_ = tunnel.Listeners()
			}
		}()
	}

	var toClose []C.Proxy
	for i := 0; i < cycles; i++ {
		p := newTestXwallProxy(t, "node-a")
		toClose = append(toClose, p)
		updateProxies(map[string]C.Proxy{
			"node-a": p,
		}, map[string]P.ProxyProvider{})
	}
	close(stop)
	readerWG.Wait()

	for _, p := range toClose {
		_ = p.Close()
	}
}

func newTestXDropProxy(t *testing.T, name string) C.Proxy {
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
		"transport":  "xdrop",
		"psk":        base64.RawURLEncoding.EncodeToString(psk),
		"public-key": base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		"xdrop": map[string]any{
			"backend":    "s3",
			"endpoint":   "https://storage.example.com",
			"region":     "us-east-1",
			"bucket":     "example-bucket",
			"access-key": "YOUR_ACCESS_KEY",
			"secret-key": "YOUR_SECRET_KEY",
		},
	})
	if err != nil {
		t.Fatalf("ParseProxy(%s): %v", name, err)
	}
	if p.Type() != C.Xwall {
		t.Fatalf("ParseProxy(%s).Type() = %v, want %v", name, p.Type(), C.Xwall)
	}
	return p
}

func TestUpdateProxiesXDropStormClosesReplacedOutbounds(t *testing.T) {
	prevProxies := tunnel.Proxies()
	prevProviders := tunnel.Providers()
	defer tunnel.UpdateProxies(prevProxies, prevProviders)

	const cycles = 12
	var replaced []C.Proxy
	var latestA, latestB C.Proxy
	for i := 0; i < cycles; i++ {
		pA := newTestXDropProxy(t, "xdrop-a")
		pB := newTestXDropProxy(t, "xdrop-b")
		if latestA != nil {
			replaced = append(replaced, latestA, latestB)
		}
		latestA, latestB = pA, pB
		updateProxies(map[string]C.Proxy{
			"xdrop-a": pA,
			"xdrop-b": pB,
		}, map[string]P.ProxyProvider{})
	}
	defer func() {
		_ = latestA.Close()
		_ = latestB.Close()
	}()

	// All replaced XDrop outbounds must be closed cleanly in background goroutines.
	meta := &C.Metadata{Host: "example.com", DstPort: 443}
	deadline := time.Now().Add(3 * time.Second)
	for idx, p := range replaced {
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			_, err := p.DialContext(ctx, meta)
			cancel()
			if errors.Is(err, xwallclient.ErrClientClosed) {
				break
			}
			if !time.Now().Before(deadline) {
				t.Fatalf("replaced XDrop outbound #%d was not closed after updateProxies storm, err=%v", idx, err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}
