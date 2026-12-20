package outbound_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/redwall-core/xwall/v2/pkg/xwallclient"
)

func newRealIdleXwallAdapter(t *testing.T, transport string) *outbound.Xwall {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate x25519 key: %v", err)
	}
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		t.Fatalf("generate psk: %v", err)
	}

	opt := outbound.XwallOption{
		Name:      "lifecycle-" + transport,
		Transport: transport,
		PSK:       base64.RawURLEncoding.EncodeToString(psk),
		PublicKey: base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}
	switch transport {
	case "h2":
		opt.Server = "127.0.0.1"
		opt.Port = 1
		opt.SNI = "edge.example.com"
		opt.Path = "/lifecycle-test"
	case "xmine":
		opt.Server = "127.0.0.1"
		opt.Port = 25565
	case "xdrop":
		opt.XDrop = &outbound.XwallXDropOption{
			Backend:   "s3",
			Endpoint:  "https://storage.example.com",
			Region:    "us-east-1",
			Bucket:    "example-bucket",
			AccessKey: "YOUR_ACCESS_KEY",
			SecretKey: "YOUR_SECRET_KEY",
		}
	default:
		t.Fatalf("unknown transport %q", transport)
	}

	ad, err := outbound.NewXwall(opt)
	if err != nil {
		t.Fatalf("NewXwall(%s): %v", transport, err)
	}
	return ad
}

func TestDrainAndCloseRealIdleAdapter(t *testing.T) {
	for _, transport := range []string{"h2", "xmine", "xdrop"} {
		transport := transport
		t.Run(transport, func(t *testing.T) {
			ad := newRealIdleXwallAdapter(t, transport)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			start := time.Now()
			if err := ad.DrainAndClose(ctx); err != nil {
				t.Fatalf("DrainAndClose(%s): %v", transport, err)
			}
			if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
				t.Fatalf("DrainAndClose(%s) on idle adapter took %v, want immediate (< 200ms)", transport, elapsed)
			}

			// Subsequent dials must fail immediately with ErrClientClosed without touching the network.
			dialCtx, dialCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer dialCancel()
			_, err := ad.DialContext(dialCtx, &C.Metadata{Host: "example.com", DstPort: 443})
			if !errors.Is(err, xwallclient.ErrClientClosed) {
				t.Fatalf("DialContext after DrainAndClose(%s) = %v, want ErrClientClosed", transport, err)
			}
			_, err = ad.ListenPacketContext(dialCtx, &C.Metadata{Host: "example.com", DstPort: 53})
			if !errors.Is(err, xwallclient.ErrClientClosed) {
				t.Fatalf("ListenPacketContext after DrainAndClose(%s) = %v, want ErrClientClosed", transport, err)
			}
		})
	}
}

func TestRepeatedIdleClose(t *testing.T) {
	for _, transport := range []string{"h2", "xmine", "xdrop"} {
		transport := transport
		t.Run(transport, func(t *testing.T) {
			ad := newRealIdleXwallAdapter(t, transport)

			// Sequential Close() and DrainAndClose() must be strictly idempotent.
			for i := 0; i < 5; i++ {
				if err := ad.Close(); err != nil {
					t.Fatalf("Close(%s) #%d: %v", transport, i, err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := ad.DrainAndClose(ctx); err != nil {
				t.Fatalf("DrainAndClose(%s) after Close: %v", transport, err)
			}

			// Concurrent repeated Close() / DrainAndClose() under -race.
			ad2 := newRealIdleXwallAdapter(t, transport)
			var wg sync.WaitGroup
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					if idx%2 == 0 {
						_ = ad2.Close()
					} else {
						cctx, ccancel := context.WithTimeout(context.Background(), time.Second)
						defer ccancel()
						_ = ad2.DrainAndClose(cctx)
					}
				}(i)
			}
			wg.Wait()
		})
	}
}

func TestDrainAndCloseMultipleActiveConnections(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping multi-connection drain test in short mode")
	}

	srvHost, srvPort, pubB64, pskB64 := startLocalXMineServer(t)

	// Start local TCP echo server.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	t.Cleanup(func() { _ = tcpLn.Close() })
	go func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpEchoPort := uint16(tcpLn.Addr().(*net.TCPAddr).Port)

	ad, err := outbound.NewXwall(outbound.XwallOption{
		Name:      "multi-drain-xmine",
		Transport: "xmine",
		Server:    srvHost,
		Port:      srvPort,
		PSK:       pskB64,
		PublicKey: pubB64,
		XMine: &outbound.XwallXMineOption{
			ProtocolVersion: 777,
			ServerAddress:   "play.example.com",
			Username:        "DrainUser",
		},
	})
	if err != nil {
		t.Fatalf("NewXwall: %v", err)
	}
	t.Cleanup(func() { _ = ad.Close() })

	const numConns = 6
	conns := make([]C.Conn, numConns)
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dialCancel()
	for i := 0; i < numConns; i++ {
		c, derr := ad.DialContext(dialCtx, &C.Metadata{
			Host:    "127.0.0.1",
			DstPort: tcpEchoPort,
			NetWork: C.TCP,
		})
		if derr != nil {
			t.Fatalf("DialContext #%d: %v", i, derr)
		}
		conns[i] = c
	}

	drainDone := make(chan error, 1)
	go func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer dcancel()
		drainDone <- ad.DrainAndClose(dctx)
	}()

	// Wait briefly so DrainAndClose enters draining state.
	select {
	case err := <-drainDone:
		t.Fatalf("DrainAndClose finished prematurely with %d active connections: %v", numConns, err)
	case <-time.After(80 * time.Millisecond):
	}

	// New dials must fail immediately with ErrClientClosed while draining.
	_, err = ad.DialContext(dialCtx, &C.Metadata{Host: "127.0.0.1", DstPort: tcpEchoPort, NetWork: C.TCP})
	if !errors.Is(err, xwallclient.ErrClientClosed) {
		t.Fatalf("DialContext while draining = %v, want ErrClientClosed", err)
	}

	// Close the first half concurrently; DrainAndClose must still wait for the rest.
	var firstHalf sync.WaitGroup
	for i := 0; i < numConns/2; i++ {
		firstHalf.Add(1)
		go func(c C.Conn) {
			defer firstHalf.Done()
			_ = c.Close()
		}(conns[i])
	}
	firstHalf.Wait()

	select {
	case err := <-drainDone:
		t.Fatalf("DrainAndClose finished prematurely while %d connections were still open: %v", numConns-numConns/2, err)
	case <-time.After(80 * time.Millisecond):
	}

	// Close the remaining connections simultaneously under -race.
	var secondHalf sync.WaitGroup
	for i := numConns / 2; i < numConns; i++ {
		secondHalf.Add(1)
		go func(c C.Conn) {
			defer secondHalf.Done()
			_ = c.Close()
		}(conns[i])
	}
	secondHalf.Wait()

	select {
	case err := <-drainDone:
		if err != nil {
			t.Fatalf("DrainAndClose returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DrainAndClose did not finish after all active connections closed")
	}
}

func TestAutoCloseProxyAdapterCloseInterruptsDrain(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping autoCloseProxyAdapter close-interrupts-drain test in short mode")
	}

	srvHost, srvPort, pubB64, pskB64 := startLocalXMineServer(t)

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	t.Cleanup(func() { _ = tcpLn.Close() })
	go func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpEchoPort := uint16(tcpLn.Addr().(*net.TCPAddr).Port)

	raw, err := outbound.NewXwall(outbound.XwallOption{
		Name:      "autoclose-interrupt-drain",
		Transport: "xmine",
		Server:    srvHost,
		Port:      srvPort,
		PSK:       pskB64,
		PublicKey: pubB64,
		XMine: &outbound.XwallXMineOption{
			ProtocolVersion: 777,
			ServerAddress:   "play.example.com",
			Username:        "DrainInt",
		},
	})
	if err != nil {
		t.Fatalf("NewXwall: %v", err)
	}
	wrapped := outbound.NewAutoCloseProxyAdapter(raw)
	t.Cleanup(func() { _ = wrapped.Close() })

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dialCancel()
	conn, err := wrapped.DialContext(dialCtx, &C.Metadata{
		Host:    "127.0.0.1",
		DstPort: tcpEchoPort,
		NetWork: C.TCP,
	})
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	drainer, ok := wrapped.(interface{ DrainAndClose(context.Context) error })
	if !ok {
		t.Fatal("autoCloseProxyAdapter does not implement DrainAndClose")
	}

	drainDone := make(chan error, 1)
	go func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer dcancel()
		drainDone <- drainer.DrainAndClose(dctx)
	}()

	// Wait briefly until DrainAndClose is actively waiting on the open stream.
	select {
	case err := <-drainDone:
		t.Fatalf("DrainAndClose finished prematurely while stream was active: %v", err)
	case <-time.After(80 * time.Millisecond):
	}

	// Direct Close() must interrupt the 60s DrainAndClose immediately without blocking.
	start := time.Now()
	if err := wrapped.Close(); err != nil {
		t.Fatalf("wrapped.Close(): %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("wrapped.Close() blocked for %v while DrainAndClose was active, want immediate (< 500ms)", elapsed)
	}

	select {
	case err := <-drainDone:
		if err != nil {
			t.Fatalf("DrainAndClose after Close() returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("DrainAndClose did not unblock after concurrent Close()")
	}
}
