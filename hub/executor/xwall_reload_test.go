package executor

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"sync/atomic"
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

type mockXwallAdapter struct {
	C.ProxyAdapter
	onClose func() error
}

func (m *mockXwallAdapter) Close() error {
	if m.onClose != nil {
		return m.onClose()
	}
	return nil
}

func newTestXMineProxy(t *testing.T, name string) C.Proxy {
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
		"transport":  "xmine",
		"server":     "play.example.com",
		"port":       25565,
		"psk":        base64.RawURLEncoding.EncodeToString(psk),
		"public-key": base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
	})
	if err != nil {
		t.Fatalf("ParseProxy(%s): %v", name, err)
	}
	if p.Type() != C.Xwall {
		t.Fatalf("ParseProxy(%s).Type() = %v, want %v", name, p.Type(), C.Xwall)
	}
	return p
}

func TestShutdownClosesActiveXwallProxiesAndProviders(t *testing.T) {
	prevProxies := tunnel.Proxies()
	prevProviders := tunnel.Providers()
	defer tunnel.UpdateProxies(prevProxies, prevProviders)

	directH2 := newTestXwallProxy(t, "shutdown-h2")
	directXDrop := newTestXDropProxy(t, "shutdown-xdrop")
	directXMine := newTestXMineProxy(t, "shutdown-xmine")
	provXDrop := newTestXDropProxy(t, "shutdown-prov-xdrop")
	defer func() {
		_ = directH2.Close()
		_ = directXDrop.Close()
		_ = directXMine.Close()
		_ = provXDrop.Close()
	}()

	hc := provider.NewHealthCheck([]C.Proxy{provXDrop}, "", 0, 0, false, nil)
	prov, err := provider.NewCompatibleProvider("shutdown-sub", []C.Proxy{provXDrop}, hc)
	if err != nil {
		t.Fatalf("NewCompatibleProvider: %v", err)
	}
	defer func() { _ = prov.Close() }()

	tunnel.UpdateProxies(map[string]C.Proxy{
		"shutdown-h2":    directH2,
		"shutdown-xdrop": directXDrop,
		"shutdown-xmine": directXMine,
	}, map[string]P.ProxyProvider{
		"shutdown-sub": prov,
	})

	Shutdown()

	// Shutdown() waits (bounded) for all active Xwall adapters to close,
	// so every active proxy and provider proxy must already be closed.
	meta := &C.Metadata{Host: "example.com", DstPort: 443}
	for _, tc := range []struct {
		name string
		p    C.Proxy
	}{
		{name: "direct-h2", p: directH2},
		{name: "direct-xdrop", p: directXDrop},
		{name: "direct-xmine", p: directXMine},
		{name: "provider-xdrop", p: provXDrop},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		_, dialErr := tc.p.DialContext(ctx, meta)
		cancel()
		if !errors.Is(dialErr, xwallclient.ErrClientClosed) {
			t.Fatalf("expected %s to be closed by Shutdown(), got err=%v", tc.name, dialErr)
		}
	}
}

func TestCloseXwallAdaptersWithTimeoutBoundsSlowClose(t *testing.T) {
	release := make(chan struct{})
	closed := make(chan struct{})
	defer func() {
		close(release)
		<-closed
	}()

	slow := &mockXwallAdapter{
		onClose: func() error {
			defer close(closed)
			<-release
			return nil
		},
	}

	start := time.Now()
	closeXwallAdaptersWithTimeout([]C.ProxyAdapter{slow}, 80*time.Millisecond)
	elapsed := time.Since(start)
	if elapsed < 60*time.Millisecond || elapsed > 500*time.Millisecond {
		t.Fatalf("closeXwallAdaptersWithTimeout elapsed=%v, want bounded around 80ms", elapsed)
	}
}

func TestXwallAsyncCloserBoundsConcurrency(t *testing.T) {
	const maxWorkers = 4
	const total = 20

	closer := newXwallAsyncCloser(maxWorkers)
	var active atomic.Int32
	var maxActive atomic.Int32
	var closedCount atomic.Int32

	adapters := make([]C.ProxyAdapter, total)
	for i := 0; i < total; i++ {
		adapters[i] = &mockXwallAdapter{
			onClose: func() error {
				cur := active.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(15 * time.Millisecond)
				active.Add(-1)
				closedCount.Add(1)
				return nil
			},
		}
	}

	closer.enqueue(adapters)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	closer.wait(ctx)

	if got := closedCount.Load(); got != total {
		t.Fatalf("closedCount = %d, want %d", got, total)
	}
	if got := maxActive.Load(); got > maxWorkers {
		t.Fatalf("max concurrent Close() calls = %d, want <= %d", got, maxWorkers)
	}
}

type mockDrainableXwallAdapter struct {
	mockXwallAdapter
	onStartDrain func() bool
	onDrain      func(context.Context) error
}

func (m *mockDrainableXwallAdapter) StartDrain() bool {
	if m.onStartDrain != nil {
		return m.onStartDrain()
	}
	return true
}

func (m *mockDrainableXwallAdapter) DrainAndClose(ctx context.Context) error {
	if m.onDrain != nil {
		return m.onDrain(ctx)
	}
	return m.Close()
}

func TestXwallAsyncCloserGracefulDrainAndShutdown(t *testing.T) {
	t.Run("idle_adapter_closes_immediately", func(t *testing.T) {
		closer := newXwallAsyncCloser(2)
		closer.drainGrace = 3 * time.Second

		closed := make(chan struct{})
		ad := &mockDrainableXwallAdapter{
			onDrain: func(ctx context.Context) error {
				close(closed)
				return nil
			},
		}

		start := time.Now()
		closer.enqueue([]C.ProxyAdapter{ad})
		select {
		case <-closed:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("idle adapter did not close immediately")
		}
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("idle adapter close took %v, want immediate", elapsed)
		}
	})

	t.Run("active_stream_survives_reload_until_finished", func(t *testing.T) {
		closer := newXwallAsyncCloser(2)
		closer.drainGrace = 2 * time.Second

		drainStarted := make(chan struct{})
		streamDone := make(chan struct{})
		closed := make(chan struct{})
		var closedByCtx atomic.Bool

		ad := &mockDrainableXwallAdapter{
			onDrain: func(ctx context.Context) error {
				close(drainStarted)
				select {
				case <-streamDone:
				case <-ctx.Done():
					closedByCtx.Store(true)
				}
				close(closed)
				return nil
			},
		}

		closer.enqueue([]C.ProxyAdapter{ad})
		<-drainStarted

		// Adapter must stay open while the in-flight stream is still active.
		select {
		case <-closed:
			t.Fatal("adapter closed prematurely while stream was active")
		case <-time.After(60 * time.Millisecond):
		}

		// Finishing the active stream allows immediate close.
		close(streamDone)
		select {
		case <-closed:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("adapter did not close after active stream completed")
		}
		if closedByCtx.Load() {
			t.Fatal("adapter closed due to grace timeout instead of stream completion")
		}
	})

	t.Run("shutdown_wait_cancels_drain_grace_immediately", func(t *testing.T) {
		closer := newXwallAsyncCloser(2)
		closer.drainGrace = 5 * time.Second

		drainStarted := make(chan struct{})
		var cancelled atomic.Bool

		ad := &mockDrainableXwallAdapter{
			onDrain: func(ctx context.Context) error {
				close(drainStarted)
				<-ctx.Done()
				cancelled.Store(true)
				return nil
			},
		}

		closer.enqueue([]C.ProxyAdapter{ad})
		<-drainStarted

		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		closer.wait(ctx)
		if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
			t.Fatalf("wait() took %v, expected immediate drain cancellation", elapsed)
		}
		if !cancelled.Load() {
			t.Fatal("expected DrainAndClose context to be cancelled on wait()")
		}
	})
}

func TestXwallAsyncCloserNoHoLBlockingForIdleAdapters(t *testing.T) {
	const numWorkers = 8
	const numIdle = 10

	closer := newXwallAsyncCloser(numWorkers)
	closer.drainGrace = 60 * time.Second

	allBusy := make(chan struct{}, numWorkers)
	releaseBusy := make(chan struct{})
	defer func() {
		close(releaseBusy)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		closer.wait(ctx)
	}()

	busyAdapters := make([]C.ProxyAdapter, numWorkers)
	for i := 0; i < numWorkers; i++ {
		busyAdapters[i] = &mockDrainableXwallAdapter{
			onStartDrain: func() bool { return true },
			onDrain: func(ctx context.Context) error {
				allBusy <- struct{}{}
				select {
				case <-releaseBusy:
				case <-ctx.Done():
				}
				return nil
			},
		}
	}
	closer.enqueue(busyAdapters)

	for i := 0; i < numWorkers; i++ {
		select {
		case <-allBusy:
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for busy drain worker %d/%d", i+1, numWorkers)
		}
	}

	// Enqueue 10 idle adapters while all 8 drain workers are occupied with 60s drains,
	// plus 1 active adapter that must be marked draining immediately on enqueue.
	var queuedActiveDraining atomic.Bool
	queuedActive := &mockDrainableXwallAdapter{
		onStartDrain: func() bool {
			queuedActiveDraining.Store(true)
			return true
		},
		onDrain: func(ctx context.Context) error {
			return nil
		},
	}

	var idleClosed atomic.Int32
	idleDone := make(chan struct{})
	idleAdapters := make([]C.ProxyAdapter, 0, numIdle+1)
	for i := 0; i < numIdle; i++ {
		idleAdapters = append(idleAdapters, &mockDrainableXwallAdapter{
			mockXwallAdapter: mockXwallAdapter{
				onClose: func() error {
					if idleClosed.Add(1) == numIdle {
						close(idleDone)
					}
					return nil
				},
			},
			onStartDrain: func() bool { return false },
		})
	}
	idleAdapters = append(idleAdapters, queuedActive)

	start := time.Now()
	closer.enqueue(idleAdapters)

	if !queuedActiveDraining.Load() {
		t.Fatal("active adapter enqueued behind 8 busy workers was not immediately marked draining")
	}

	select {
	case <-idleDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("idle adapters blocked behind busy drain workers: only %d/%d closed", idleClosed.Load(), numIdle)
	}
	if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
		t.Fatalf("10 idle adapters took %v to close behind 8 busy workers, want < 100ms", elapsed)
	}
}
