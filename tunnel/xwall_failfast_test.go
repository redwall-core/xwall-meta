package tunnel_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
)

type countingProxy struct {
	C.Proxy
	dials atomic.Int32
}

func (p *countingProxy) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	p.dials.Add(1)
	return p.Proxy.DialContext(ctx, metadata)
}

func buildFailFastXwallBinary(t *testing.T) string {
	t.Helper()
	binName := "xwall-srv"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-o", binPath, "github.com/redwall-core/xwall/v2/cmd/xwall")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build xwall server: %v\n%s", err, string(out))
	}
	return binPath
}

func reserveTCPPort(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve tcp port: %v", err)
	}
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("close probe listener: %v", err)
	}
	return addr, port
}

func writeTestSelfSignedCert(t *testing.T, dir string) (string, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "edge.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	sum := sha256.Sum256(der)
	return certPath, keyPath, hex.EncodeToString(sum[:])
}

type localH2APIServer struct {
	host       string
	port       int
	pubB64     string
	pskB64     string
	path       string
	certSHA256 string
	apiAddr    string
	apiToken   string
	userName   string
}

func startLocalH2ServerWithAPI(t *testing.T, binPath string) localH2APIServer {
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
	secretPath := "/ff-h2-tun"

	tmpDir := t.TempDir()
	certPath, keyPath, certPin := writeTestSelfSignedCert(t, tmpDir)

	listenAddr, port := reserveTCPPort(t)
	apiAddr, _ := reserveTCPPort(t)
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		t.Fatalf("split listen addr: %v", err)
	}

	cfgBytes, err := json.Marshal(map[string]any{
		"listen":                listenAddr,
		"transport":             "tls",
		"path":                  secretPath,
		"tls_cert":              certPath,
		"tls_key":               keyPath,
		"private_key":           privB64,
		"allow_private_targets": true,
		"users": []map[string]string{
			{"name": userName, "psk": pskB64},
		},
		"api_listen": apiAddr,
		"api_token":  apiToken,
	})
	if err != nil {
		t.Fatalf("marshal h2 server config: %v", err)
	}
	cfgPath := filepath.Join(tmpDir, "h2-server.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatalf("write h2 server config: %v", err)
	}

	srvCtx, srvCancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(srvCtx, binPath, "server", "-c", cfgPath)
	if err := cmd.Start(); err != nil {
		srvCancel()
		t.Fatalf("start local h2 server: %v", err)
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
				return localH2APIServer{
					host:       host,
					port:       port,
					pubB64:     pubB64,
					pskB64:     pskB64,
					path:       secretPath,
					certSHA256: certPin,
					apiAddr:    apiAddr,
					apiToken:   apiToken,
					userName:   userName,
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("local h2 server failed to start on %s / api %s", listenAddr, apiAddr)
	return localH2APIServer{}
}

func assertHandleTCPConnFailFastSingleAttempt(t *testing.T, proxy C.Proxy, echoPort uint16, label string) {
	t.Helper()
	cp := &countingProxy{Proxy: proxy}
	tunnel.UpdateProxies(map[string]C.Proxy{
		"GLOBAL":     cp,
		proxy.Name(): cp,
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
		t.Fatalf("%s: HandleTCPConn hung beyond 3s (expected fail-fast < 1s)", label)
	}
	elapsed := time.Since(start)
	if elapsed >= time.Second {
		t.Fatalf("%s: took %v, want < 1s (must fail-fast without burning 5s DefaultTCPTimeout)", label, elapsed)
	}
	if got := cp.dials.Load(); got != 1 {
		t.Fatalf("%s: DialContext called %d times, want exactly 1 (no retries on permanent error)", label, got)
	}
}

func TestHandleTCPConnXwallPermanentErrorsFailFastAllTransports(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping xwall fail-fast integration test in short mode")
	}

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

	// --- H2 transport ---
	binPath := buildFailFastXwallBinary(t)
	h2Srv := startLocalH2ServerWithAPI(t, binPath)

	t.Run("h2_wrong_psk", func(t *testing.T) {
		wrongPSK := make([]byte, 32)
		if _, err := rand.Read(wrongPSK); err != nil {
			t.Fatal(err)
		}
		p, err := adapter.ParseProxy(map[string]any{
			"name":            "h2-wrong-psk",
			"type":            "xwall",
			"server":          h2Srv.host,
			"port":            h2Srv.port,
			"sni":             "edge.example.com",
			"path":            h2Srv.path,
			"psk":             base64.RawURLEncoding.EncodeToString(wrongPSK),
			"public-key":      h2Srv.pubB64,
			"tls-cert-sha256": h2Srv.certSHA256,
		})
		if err != nil {
			t.Fatalf("ParseProxy(h2 wrong psk): %v", err)
		}
		t.Cleanup(func() { _ = p.Close() })
		assertHandleTCPConnFailFastSingleAttempt(t, p, echoPort, "h2 wrong PSK")
	})

	t.Run("h2_404_gate_reject", func(t *testing.T) {
		p, err := adapter.ParseProxy(map[string]any{
			"name":            "h2-wrong-path-404",
			"type":            "xwall",
			"server":          h2Srv.host,
			"port":            h2Srv.port,
			"sni":             "edge.example.com",
			"path":            "/wrong-gate-path",
			"psk":             h2Srv.pskB64,
			"public-key":      h2Srv.pubB64,
			"tls-cert-sha256": h2Srv.certSHA256,
		})
		if err != nil {
			t.Fatalf("ParseProxy(h2 wrong path): %v", err)
		}
		t.Cleanup(func() { _ = p.Close() })
		assertHandleTCPConnFailFastSingleAttempt(t, p, echoPort, "h2 404 gate reject")
	})

	t.Run("h2_client_closed", func(t *testing.T) {
		p, err := adapter.ParseProxy(map[string]any{
			"name":            "h2-closed",
			"type":            "xwall",
			"server":          h2Srv.host,
			"port":            h2Srv.port,
			"sni":             "edge.example.com",
			"path":            h2Srv.path,
			"psk":             h2Srv.pskB64,
			"public-key":      h2Srv.pubB64,
			"tls-cert-sha256": h2Srv.certSHA256,
		})
		if err != nil {
			t.Fatalf("ParseProxy(h2 closed): %v", err)
		}
		_ = p.Close()
		assertHandleTCPConnFailFastSingleAttempt(t, p, echoPort, "h2 ErrClientClosed")
	})

	t.Run("h2_deleted_user", func(t *testing.T) {
		p, err := adapter.ParseProxy(map[string]any{
			"name":            "h2-valid-user",
			"type":            "xwall",
			"server":          h2Srv.host,
			"port":            h2Srv.port,
			"sni":             "edge.example.com",
			"path":            h2Srv.path,
			"psk":             h2Srv.pskB64,
			"public-key":      h2Srv.pubB64,
			"tls-cert-sha256": h2Srv.certSHA256,
		})
		if err != nil {
			t.Fatalf("ParseProxy(h2 valid): %v", err)
		}
		t.Cleanup(func() { _ = p.Close() })

		tunnel.UpdateProxies(map[string]C.Proxy{
			"GLOBAL":        p,
			"h2-valid-user": p,
		}, map[string]P.ProxyProvider{})

		// Establish working TCP stream first.
		c1, s1 := net.Pipe()
		defer func() { _ = c1.Close() }()
		meta := &C.Metadata{
			NetWork: C.TCP,
			Type:    C.SOCKS5,
			Host:    "127.0.0.1",
			DstPort: echoPort,
		}
		firstDone := make(chan struct{})
		go func() {
			defer close(firstDone)
			tunnel.Tunnel.HandleTCPConn(s1, meta)
		}()

		payload := []byte("hello-h2-before-delete")
		_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c1.Write(payload); err != nil {
			t.Fatalf("write h2 payload: %v", err)
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(c1, buf); err != nil {
			t.Fatalf("read h2 echo: %v", err)
		}

		// Delete user via control API.
		req, err := http.NewRequest(http.MethodDelete, "http://"+h2Srv.apiAddr+"/api/v1/users/"+h2Srv.userName, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+h2Srv.apiToken)
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("DELETE h2 user: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("DELETE h2 user status = %d, want 200", resp.StatusCode)
		}

		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		var one [1]byte
		_, _ = c1.Read(one[:])
		_ = c1.Close()
		select {
		case <-firstDone:
		case <-time.After(2 * time.Second):
			t.Fatal("first h2 HandleTCPConn did not exit after user deletion")
		}

		assertHandleTCPConnFailFastSingleAttempt(t, p, echoPort, "h2 deleted user")
	})

	// --- XMINE transport ---
	xmSrv := startLocalXMineServerWithAPI(t)

	t.Run("xmine_wrong_psk", func(t *testing.T) {
		wrongPSK := make([]byte, 32)
		if _, err := rand.Read(wrongPSK); err != nil {
			t.Fatal(err)
		}
		p, err := adapter.ParseProxy(map[string]any{
			"name":       "xmine-ff-wrong-psk",
			"type":       "xwall",
			"transport":  "xmine",
			"server":     xmSrv.host,
			"port":       xmSrv.port,
			"psk":        base64.RawURLEncoding.EncodeToString(wrongPSK),
			"public-key": xmSrv.pubB64,
		})
		if err != nil {
			t.Fatalf("ParseProxy(xmine wrong psk): %v", err)
		}
		t.Cleanup(func() { _ = p.Close() })
		assertHandleTCPConnFailFastSingleAttempt(t, p, echoPort, "xmine wrong PSK")
	})

	t.Run("xmine_client_closed", func(t *testing.T) {
		p, err := adapter.ParseProxy(map[string]any{
			"name":       "xmine-ff-closed",
			"type":       "xwall",
			"transport":  "xmine",
			"server":     xmSrv.host,
			"port":       xmSrv.port,
			"psk":        xmSrv.pskB64,
			"public-key": xmSrv.pubB64,
		})
		if err != nil {
			t.Fatalf("ParseProxy(xmine closed): %v", err)
		}
		_ = p.Close()
		assertHandleTCPConnFailFastSingleAttempt(t, p, echoPort, "xmine ErrClientClosed")
	})

	// --- XDrop transport ---
	s3Reject := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`))
	}))
	t.Cleanup(func() { s3Reject.Close() })
	s3CertSum := sha256.Sum256(s3Reject.Certificate().Raw)
	s3CertPin := hex.EncodeToString(s3CertSum[:])

	xdPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xdPSK := make([]byte, 32)
	if _, err := rand.Read(xdPSK); err != nil {
		t.Fatal(err)
	}
	xdPubB64 := base64.RawURLEncoding.EncodeToString(xdPriv.PublicKey().Bytes())
	xdPSKB64 := base64.RawURLEncoding.EncodeToString(xdPSK)

	t.Run("xdrop_s3_403_permanent", func(t *testing.T) {
		p, err := adapter.ParseProxy(map[string]any{
			"name":       "xdrop-ff-403",
			"type":       "xwall",
			"transport":  "xdrop",
			"psk":        xdPSKB64,
			"public-key": xdPubB64,
			"xdrop": map[string]any{
				"backend":         "s3",
				"endpoint":        s3Reject.URL,
				"region":          "us-east-1",
				"bucket":          "denied-bucket",
				"prefix":          "ff",
				"access-key":      "AKIAINVALID",
				"secret-key":      "SECRETINVALID",
				"path-style":      true,
				"tls-cert-sha256": s3CertPin,
			},
		})
		if err != nil {
			t.Fatalf("ParseProxy(xdrop 403): %v", err)
		}
		t.Cleanup(func() { _ = p.Close() })
		assertHandleTCPConnFailFastSingleAttempt(t, p, echoPort, "xdrop S3 403")
	})

	t.Run("xdrop_client_closed", func(t *testing.T) {
		p, err := adapter.ParseProxy(map[string]any{
			"name":       "xdrop-ff-closed",
			"type":       "xwall",
			"transport":  "xdrop",
			"psk":        xdPSKB64,
			"public-key": xdPubB64,
			"xdrop": map[string]any{
				"backend":         "s3",
				"endpoint":        s3Reject.URL,
				"region":          "us-east-1",
				"bucket":          "denied-bucket",
				"prefix":          "ff",
				"access-key":      "AKIAINVALID",
				"secret-key":      "SECRETINVALID",
				"path-style":      true,
				"tls-cert-sha256": s3CertPin,
			},
		})
		if err != nil {
			t.Fatalf("ParseProxy(xdrop closed): %v", err)
		}
		_ = p.Close()
		assertHandleTCPConnFailFastSingleAttempt(t, p, echoPort, "xdrop ErrClientClosed")
	})
}
