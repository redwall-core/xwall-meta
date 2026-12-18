package tunnel_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
)

type localXMineAPIServer struct {
	host     string
	port     int
	pubB64   string
	pskB64   string
	apiAddr  string
	apiToken string
	userName string
}

func startLocalXMineServerWithAPI(t *testing.T) localXMineAPIServer {
	t.Helper()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate x25519 key: %v", err)
	}
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		t.Fatalf("generate psk: %v", err)
	}
	tokBytes := make([]byte, 24)
	if _, err := rand.Read(tokBytes); err != nil {
		t.Fatalf("generate api token: %v", err)
	}

	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	pskB64 := base64.RawURLEncoding.EncodeToString(psk)
	apiToken := base64.RawURLEncoding.EncodeToString(tokBytes)
	userName := "tester"

	tmpDir := t.TempDir()
	binName := "xwall-srv"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmpDir, binName)

	buildCmd := exec.Command("go", "build", "-o", binPath, "github.com/redwall-core/xwall/v2/cmd/xwall")
	buildOut, err := buildCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build xwall server: %v\n%s", err, string(buildOut))
	}

	reservePort := func() string {
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatalf("reserve tcp port: %v", lerr)
		}
		addr := ln.Addr().String()
		if cerr := ln.Close(); cerr != nil {
			t.Fatalf("close probe listener: %v", cerr)
		}
		return addr
	}

	listenAddr := reservePort()
	apiAddr := reservePort()

	host, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		t.Fatalf("split listen addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse listen port: %v", err)
	}

	cfgBytes, err := json.Marshal(map[string]any{
		"listen":                listenAddr,
		"transport":             "xmine",
		"private_key":           privB64,
		"allow_private_targets": true,
		"users": []map[string]string{
			{"name": userName, "psk": pskB64},
		},
		"api_listen": apiAddr,
		"api_token":  apiToken,
		"xmine": map[string]any{
			"protocol_version": 777,
		},
	})
	if err != nil {
		t.Fatalf("marshal server config: %v", err)
	}
	cfgPath := filepath.Join(tmpDir, "server.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatalf("write server config: %v", err)
	}

	srvCtx, srvCancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(srvCtx, binPath, "server", "-c", cfgPath)
	if err := cmd.Start(); err != nil {
		srvCancel()
		t.Fatalf("start xwall server: %v", err)
	}

	t.Cleanup(func() {
		srvCancel()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c1, e1 := net.DialTimeout("tcp", listenAddr, 100*time.Millisecond)
		if e1 == nil {
			_ = c1.Close()
			c2, e2 := net.DialTimeout("tcp", apiAddr, 100*time.Millisecond)
			if e2 == nil {
				_ = c2.Close()
				return localXMineAPIServer{
					host:     host,
					port:     port,
					pubB64:   pubB64,
					pskB64:   pskB64,
					apiAddr:  apiAddr,
					apiToken: apiToken,
					userName: userName,
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("local xmine server failed to start on %s / api %s", listenAddr, apiAddr)
	return localXMineAPIServer{}
}

func TestHandleTCPConnXMineFailFastWrongPSKAndDeletedUser(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping xmine fail-fast integration test in short mode")
	}

	srv := startLocalXMineServerWithAPI(t)

	// Start local TCP echo target.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo target: %v", err)
	}
	t.Cleanup(func() { _ = echoLn.Close() })
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := uint16(echoLn.Addr().(*net.TCPAddr).Port)

	prevMode := tunnel.Mode()
	prevProxies := tunnel.Proxies()
	prevProviders := tunnel.Providers()
	prevStatus := tunnel.Status()
	t.Cleanup(func() {
		switch prevStatus {
		case tunnel.Suspend:
			tunnel.OnSuspend()
		case tunnel.Inner:
			tunnel.OnInnerLoading()
		default:
			tunnel.OnRunning()
		}
		tunnel.SetMode(prevMode)
		tunnel.UpdateProxies(prevProxies, prevProviders)
	})

	tunnel.OnRunning()
	tunnel.SetMode(tunnel.Global)

	t.Run("wrong_psk_fails_fast_under_1s", func(t *testing.T) {
		wrongPSK := make([]byte, 32)
		if _, err := rand.Read(wrongPSK); err != nil {
			t.Fatalf("generate wrong psk: %v", err)
		}
		badProxy, err := adapter.ParseProxy(map[string]any{
			"name":       "xmine-wrong-psk",
			"type":       "xwall",
			"transport":  "xmine",
			"server":     srv.host,
			"port":       srv.port,
			"psk":        base64.RawURLEncoding.EncodeToString(wrongPSK),
			"public-key": srv.pubB64,
		})
		if err != nil {
			t.Fatalf("ParseProxy(wrong psk): %v", err)
		}
		t.Cleanup(func() { _ = badProxy.Close() })

		tunnel.UpdateProxies(map[string]C.Proxy{
			"GLOBAL":          badProxy,
			"xmine-wrong-psk": badProxy,
		}, map[string]P.ProxyProvider{})

		clientConn, serverConn := net.Pipe()
		defer func() { _ = clientConn.Close() }()

		meta := &C.Metadata{
			NetWork: C.TCP,
			Type:    C.SOCKS5,
			Host:    "127.0.0.1",
			DstPort: echoPort,
		}

		start := time.Now()
		done := make(chan struct{})
		go func() {
			defer close(done)
			tunnel.Tunnel.HandleTCPConn(serverConn, meta)
		}()

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("HandleTCPConn with wrong PSK hung beyond 3s (expected fail-fast < 1s)")
		}
		elapsed := time.Since(start)
		if elapsed >= time.Second {
			t.Fatalf("wrong PSK took %v, want < 1s (must fail-fast without burning 5s DefaultTCPTimeout)", elapsed)
		}
	})

	t.Run("deleted_user_fails_fast_under_1s", func(t *testing.T) {
		goodProxy, err := adapter.ParseProxy(map[string]any{
			"name":       "xmine-valid-user",
			"type":       "xwall",
			"transport":  "xmine",
			"server":     srv.host,
			"port":       srv.port,
			"psk":        srv.pskB64,
			"public-key": srv.pubB64,
		})
		if err != nil {
			t.Fatalf("ParseProxy(valid user): %v", err)
		}
		t.Cleanup(func() { _ = goodProxy.Close() })

		tunnel.UpdateProxies(map[string]C.Proxy{
			"GLOBAL":           goodProxy,
			"xmine-valid-user": goodProxy,
		}, map[string]P.ProxyProvider{})

		// 1. Establish a working TCP stream through tunnel.
		clientConn, serverConn := net.Pipe()
		defer func() { _ = clientConn.Close() }()

		meta := &C.Metadata{
			NetWork: C.TCP,
			Type:    C.SOCKS5,
			Host:    "127.0.0.1",
			DstPort: echoPort,
		}
		firstDone := make(chan struct{})
		go func() {
			defer close(firstDone)
			tunnel.Tunnel.HandleTCPConn(serverConn, meta)
		}()

		payload := []byte("hello-before-delete")
		_ = clientConn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := clientConn.Write(payload); err != nil {
			t.Fatalf("write initial payload: %v", err)
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(clientConn, buf); err != nil {
			t.Fatalf("read initial echo: %v", err)
		}
		if string(buf) != string(payload) {
			t.Fatalf("echo = %q, want %q", string(buf), string(payload))
		}

		// 2. Revoke the user via server control API: DELETE /api/v1/users/tester.
		req, err := http.NewRequest(http.MethodDelete, "http://"+srv.apiAddr+"/api/v1/users/"+srv.userName, nil)
		if err != nil {
			t.Fatalf("new DELETE request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+srv.apiToken)
		httpClient := &http.Client{Timeout: 3 * time.Second}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("DELETE /api/v1/users/%s: %v", srv.userName, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("DELETE /api/v1/users/%s status = %d, want 200", srv.userName, resp.StatusCode)
		}

		// 3. Existing connection must close cleanly after session kick.
		_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var one [1]byte
		if _, rerr := clientConn.Read(one[:]); rerr == nil {
			t.Fatal("expected EOF/error on kicked active connection")
		}
		_ = clientConn.Close()
		select {
		case <-firstDone:
		case <-time.After(2 * time.Second):
			t.Fatal("first HandleTCPConn did not exit after user deletion")
		}

		// 4. Subsequent request through xwall-meta must fail-fast in < 1s.
		c2, s2 := net.Pipe()
		defer func() { _ = c2.Close() }()

		start := time.Now()
		secondDone := make(chan struct{})
		go func() {
			defer close(secondDone)
			tunnel.Tunnel.HandleTCPConn(s2, meta)
		}()

		select {
		case <-secondDone:
		case <-time.After(3 * time.Second):
			t.Fatal("HandleTCPConn after DELETE user hung beyond 3s (expected fail-fast < 1s)")
		}
		elapsed := time.Since(start)
		if elapsed >= time.Second {
			t.Fatalf("post-DELETE request took %v, want < 1s (must fail-fast without burning 5s DefaultTCPTimeout)", elapsed)
		}
	})
}
