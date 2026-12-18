package executor

import (
	"bytes"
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
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/profile/cachefile"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
)

type localXwallStats struct {
	ActiveSessions int `json:"active_sessions"`
	ActiveLinks    int `json:"active_links"`
	ActiveStreams  int `json:"active_streams"`
	ActiveUDPFlows int `json:"active_udp_flows"`
}

type localXwallServer struct {
	transport string
	host      string
	port      int
	pubB64    string
	pskB64    string
	path      string
	apiAddr   string
	apiToken  string
	s3Mock    *mockS3Server
	s3Bucket  string
	s3Prefix  string
}

var (
	xwallBinOnce sync.Once
	xwallBinDir  string
	xwallBinPath string
	xwallBinErr  error
)

func TestMain(m *testing.M) {
	prevHome := C.Path.HomeDir()
	testHomeDir, err := os.MkdirTemp("", "xwall-executor-home-*")
	if err == nil {
		C.SetHomeDir(testHomeDir)
	}

	code := m.Run()

	if c := cachefile.Cache(); c != nil && c.DB != nil {
		_ = c.Close()
	}
	if testHomeDir != "" {
		C.SetHomeDir(prevHome)
		_ = os.RemoveAll(testHomeDir)
	}
	if xwallBinDir != "" {
		_ = os.RemoveAll(xwallBinDir)
	}
	os.Exit(code)
}

func getXwallBinary(t *testing.T) string {
	t.Helper()
	xwallBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "xwall-e2e-bin-*")
		if err != nil {
			xwallBinErr = err
			return
		}
		xwallBinDir = dir
		binName := "xwall-srv"
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		binPath := filepath.Join(dir, binName)
		cmd := exec.Command("go", "build", "-o", binPath, "github.com/redwall-core/xwall/v2/cmd/xwall")
		out, err := cmd.CombinedOutput()
		if err != nil {
			xwallBinErr = fmt.Errorf("go build xwall: %w\n%s", err, string(out))
			return
		}
		xwallBinPath = binPath
	})
	if xwallBinErr != nil {
		t.Fatalf("%v", xwallBinErr)
	}
	return xwallBinPath
}

func reserveLoopbackAddr(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("close probe listener: %v", err)
	}
	return addr, port
}

func writeSelfSignedCert(t *testing.T, dir string) (string, string) {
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
	return certPath, keyPath
}

type mockS3Server struct {
	srv     *httptest.Server
	bucket  string
	mu      sync.Mutex
	objects map[string][]byte
}

func newMockS3Server(t *testing.T, bucket string) *mockS3Server {
	t.Helper()
	m := &mockS3Server{
		bucket:  bucket,
		objects: make(map[string][]byte),
	}
	m.srv = httptest.NewTLSServer(http.HandlerFunc(m.handle))
	t.Cleanup(func() { m.srv.Close() })
	return m
}

func (m *mockS3Server) certSHA256Hex() string {
	sum := sha256.Sum256(m.srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func (m *mockS3Server) objectCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.objects)
}

func (m *mockS3Server) waitZeroObjects(t *testing.T, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if m.objectCount() == 0 {
			return
		}
		if !time.Now().Before(deadline) {
			m.mu.Lock()
			keys := make([]string, 0, len(m.objects))
			for k := range m.objects {
				keys = append(keys, k)
			}
			m.mu.Unlock()
			t.Fatalf("mock S3 still has %d residual object(s): %v", len(keys), keys)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (m *mockS3Server) handle(w http.ResponseWriter, r *http.Request) {
	prefix := "/" + m.bucket
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	key := strings.TrimPrefix(rest, "/")

	// Batch delete: POST /<bucket>?delete
	if r.Method == http.MethodPost && r.URL.Query().Has("delete") {
		body, _ := io.ReadAll(r.Body)
		var delReq struct {
			Objects []struct {
				Key string `xml:"Key"`
			} `xml:"Object"`
		}
		_ = xml.Unmarshal(body, &delReq)
		m.mu.Lock()
		for _, obj := range delReq.Objects {
			delete(m.objects, obj.Key)
		}
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></DeleteResult>`))
		return
	}

	// ListObjectsV2: GET /<bucket>?list-type=2
	if r.Method == http.MethodGet && key == "" && r.URL.Query().Get("list-type") == "2" {
		listPrefix := r.URL.Query().Get("prefix")
		maxKeys := 1000
		if mk, err := strconv.Atoi(r.URL.Query().Get("max-keys")); err == nil && mk > 0 {
			maxKeys = mk
		}
		m.mu.Lock()
		var keys []string
		for k := range m.objects {
			if strings.HasPrefix(k, listPrefix) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		if len(keys) > maxKeys {
			keys = keys[:maxKeys]
		}
		var b strings.Builder
		b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
		for _, k := range keys {
			b.WriteString("<Contents><Key>")
			_ = xml.EscapeText(&b, []byte(k))
			b.WriteString("</Key><Size>")
			b.WriteString(strconv.Itoa(len(m.objects[k])))
			b.WriteString("</Size></Contents>")
		}
		b.WriteString("</ListBucketResult>")
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(b.String()))
		return
	}

	switch r.Method {
	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		m.mu.Lock()
		m.objects[key] = body
		m.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		m.mu.Lock()
		data, ok := m.objects[key]
		if ok {
			cp := make([]byte, len(data))
			copy(cp, data)
			data = cp
		}
		m.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	case http.MethodDelete:
		m.mu.Lock()
		delete(m.objects, key)
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func startLocalXwallServer(t *testing.T, transport string) localXwallServer {
	t.Helper()
	binPath := getXwallBinary(t)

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

	apiAddr, _ := reserveLoopbackAddr(t)
	tmpDir := t.TempDir()

	serverTransport := transport
	if transport == "h2" {
		serverTransport = "tls"
	}

	cfgMap := map[string]any{
		"transport":             serverTransport,
		"private_key":           privB64,
		"allow_private_targets": true,
		"users": []map[string]string{
			{"name": "tester", "psk": pskB64},
		},
		"api_listen": apiAddr,
		"api_token":  apiToken,
	}

	var listenAddr string
	var port int
	var secretPath string
	var s3Mock *mockS3Server
	const s3Bucket = "xdrop-e2e-bucket"
	const s3Prefix = "sync"

	switch transport {
	case "h2":
		listenAddr, port = reserveLoopbackAddr(t)
		cfgMap["listen"] = listenAddr
		certPath, keyPath := writeSelfSignedCert(t, tmpDir)
		secretPath = "/e2e-tun"
		cfgMap["path"] = secretPath
		cfgMap["tls_cert"] = certPath
		cfgMap["tls_key"] = keyPath
	case "xmine":
		listenAddr, port = reserveLoopbackAddr(t)
		cfgMap["listen"] = listenAddr
		cfgMap["xmine"] = map[string]any{
			"protocol_version": 774,
		}
	case "xdrop":
		s3Mock = newMockS3Server(t, s3Bucket)
		cfgMap["xdrop"] = map[string]any{
			"backend":          "s3",
			"endpoint":         s3Mock.srv.URL,
			"region":           "us-east-1",
			"bucket":           s3Bucket,
			"prefix":           s3Prefix,
			"access_key":       "TEST_ACCESS_KEY",
			"secret_key":       "TEST_SECRET_KEY",
			"path_style":       true,
			"tls_cert_sha256":  s3Mock.certSHA256Hex(),
			"send_interval_ms": 20,
			"active_poll_ms":   40,
			"wake_max_poll_ms": 80,
			"sleep_poll_ms":    200,
			"sleep_after_sec":  30,
			"poll_jitter_pct":  0,
		}
	default:
		t.Fatalf("unsupported transport %q", transport)
	}

	cfgBytes, err := json.Marshal(cfgMap)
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
		t.Fatalf("start xwall %s server: %v", transport, err)
	}
	t.Cleanup(func() {
		srvCancel()
		_ = cmd.Wait()
	})

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		listenReady := listenAddr == ""
		if !listenReady {
			if c1, e1 := net.DialTimeout("tcp", listenAddr, 100*time.Millisecond); e1 == nil {
				_ = c1.Close()
				listenReady = true
			}
		}
		if listenReady {
			if c2, e2 := net.DialTimeout("tcp", apiAddr, 100*time.Millisecond); e2 == nil {
				_ = c2.Close()
				return localXwallServer{
					transport: transport,
					host:      "127.0.0.1",
					port:      port,
					pubB64:    pubB64,
					pskB64:    pskB64,
					path:      secretPath,
					apiAddr:   apiAddr,
					apiToken:  apiToken,
					s3Mock:    s3Mock,
					s3Bucket:  s3Bucket,
					s3Prefix:  s3Prefix,
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("xwall %s server did not start listening on %s / %s", transport, listenAddr, apiAddr)
	return localXwallServer{}
}

func (s localXwallServer) fetchStats(t *testing.T) localXwallStats {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+s.apiAddr+"/api/v1/stats", nil)
	if err != nil {
		t.Fatalf("new stats req: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+s.apiToken)
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/stats: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var st localXwallStats
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	return st
}

func (s localXwallServer) waitStatsZero(t *testing.T, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		st := s.fetchStats(t)
		if st.ActiveSessions == 0 && st.ActiveLinks == 0 && st.ActiveStreams == 0 && st.ActiveUDPFlows == 0 {
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("%s server stats did not drop to 0/0/0/0: got %+v", s.transport, st)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func proxyYAMLBlock(srv localXwallServer, proxyName string) string {
	switch srv.transport {
	case "h2":
		return fmt.Sprintf(`  - name: %s
    type: xwall
    server: %s
    port: %d
    psk: %s
    public-key: %s
    sni: edge.example.com
    path: %s
    skip-cert-verify: true
    pool-size: 1
`, proxyName, srv.host, srv.port, srv.pskB64, srv.pubB64, srv.path)
	case "xmine":
		return fmt.Sprintf(`  - name: %s
    type: xwall
    transport: xmine
    server: %s
    port: %d
    psk: %s
    public-key: %s
    pool-size: 1
    xmine:
      protocol-version: 774
`, proxyName, srv.host, srv.port, srv.pskB64, srv.pubB64)
	case "xdrop":
		return fmt.Sprintf(`  - name: %s
    type: xwall
    transport: xdrop
    psk: %s
    public-key: %s
    xdrop:
      backend: s3
      endpoint: %s
      region: us-east-1
      bucket: %s
      prefix: %s
      access-key: TEST_ACCESS_KEY
      secret-key: TEST_SECRET_KEY
      path-style: true
      tls-cert-sha256: %s
      send-interval-ms: 20
      active-poll-ms: 40
      wake-max-poll-ms: 80
      sleep-poll-ms: 200
      sleep-after-sec: 30
      poll-jitter-pct: 0
`, proxyName, srv.pskB64, srv.pubB64, srv.s3Mock.srv.URL, srv.s3Bucket, srv.s3Prefix, srv.s3Mock.certSHA256Hex())
	default:
		panic("unsupported transport: " + srv.transport)
	}
}

func buildReloadConfigYAML(mixedPort int, srv localXwallServer, proxyName string) []byte {
	return []byte(fmt.Sprintf(`mixed-port: %d
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: silent
proxies:
%srules:
  - MATCH,%s
`, mixedPort, proxyYAMLBlock(srv, proxyName), proxyName))
}

func TestXwallRealServerHitlessReloadH2AndXMine(t *testing.T) {
	const totalBytes = 4 * 1024 * 1024 // 4 MiB
	const chunkSize = 64 * 1024        // 64 KiB (64 chunks)
	const chunkDelay = 95 * time.Millisecond

	payload := make([]byte, totalBytes)
	for i := range payload {
		payload[i] = byte((i*31 + 17) & 0xff)
	}
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	originLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen origin: %v", err)
	}
	defer func() { _ = originLn.Close() }()

	originSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(totalBytes))
			flusher, _ := w.(http.Flusher)
			for off := 0; off < totalBytes; off += chunkSize {
				end := off + chunkSize
				if end > totalBytes {
					end = totalBytes
				}
				if _, werr := w.Write(payload[off:end]); werr != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
				time.Sleep(chunkDelay)
			}
		}),
	}
	go func() { _ = originSrv.Serve(originLn) }()
	defer func() { _ = originSrv.Close() }()

	targetURL := "http://" + originLn.Addr().String() + "/4mb.bin"

	for _, transport := range []string{"h2", "xmine"} {
		transport := transport
		t.Run(transport, func(t *testing.T) {
			srv := startLocalXwallServer(t, transport)
			_, mixedPort := reserveLoopbackAddr(t)

			cfg1, err := ParseWithBytes(buildReloadConfigYAML(mixedPort, srv, "node-"+transport))
			if err != nil {
				t.Fatalf("ParseWithBytes(1): %v", err)
			}
			ApplyConfig(cfg1, true)
			defer Shutdown()

			proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort))
			httpClient := &http.Client{
				Transport: &http.Transport{
					Proxy: http.ProxyURL(proxyURL),
				},
				Timeout: 30 * time.Second,
			}

			resp, err := httpClient.Get(targetURL)
			if err != nil {
				t.Fatalf("GET %s via %s: %v", targetURL, transport, err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("unexpected HTTP status %d", resp.StatusCode)
			}

			var reloadTriggered atomic.Bool
			reloadDone := make(chan error, 1)
			hasher := sha256.New()
			buf := make([]byte, 32*1024)
			var readBytes int64
			start := time.Now()

			for {
				n, rerr := resp.Body.Read(buf)
				if n > 0 {
					_, _ = hasher.Write(buf[:n])
					readBytes += int64(n)
					if readBytes >= 256*1024 && reloadTriggered.CompareAndSwap(false, true) {
						go func() {
							cfg2, perr := ParseWithBytes(buildReloadConfigYAML(mixedPort, srv, "node-"+transport))
							if perr != nil {
								reloadDone <- perr
								return
							}
							ApplyConfig(cfg2, true)
							reloadDone <- nil
						}()
					}
				}
				if rerr == io.EOF {
					break
				}
				if rerr != nil {
					t.Fatalf("%s stream broken at %d/%d bytes after %v: %v", transport, readBytes, totalBytes, time.Since(start), rerr)
				}
			}

			if !reloadTriggered.Load() {
				t.Fatalf("%s reload was never triggered (readBytes=%d < 256 KiB threshold)", transport, readBytes)
			}
			select {
			case err := <-reloadDone:
				if err != nil {
					t.Fatalf("reload failed: %v", err)
				}
			case <-time.After(15 * time.Second):
				t.Fatalf("%s timed out waiting for reload completion", transport)
			}
			if readBytes != totalBytes {
				t.Fatalf("%s short read: got %d bytes, want %d", transport, readBytes, totalBytes)
			}
			gotHex := hex.EncodeToString(hasher.Sum(nil))
			if gotHex != wantHex {
				t.Fatalf("%s SHA-256 mismatch: got %s, want %s", transport, gotHex, wantHex)
			}

			_ = resp.Body.Close()
			httpClient.CloseIdleConnections()
			srv.waitStatsZero(t, 5*time.Second)
		})
	}
}

func startTCPEchoServer(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.String(), addr.Port
}

func startUDPEchoServer(t *testing.T) (string, uint16) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	addr := pc.LocalAddr().(*net.UDPAddr)
	return addr.String(), uint16(addr.Port)
}

func TestXwallRealShutdownClosesAllTransports(t *testing.T) {
	h2Srv := startLocalXwallServer(t, "h2")
	xmineSrv := startLocalXwallServer(t, "xmine")
	xdropSrv := startLocalXwallServer(t, "xdrop")

	_, echoPort := startTCPEchoServer(t)
	_, mixedPort := reserveLoopbackAddr(t)

	cfgYAML := []byte(fmt.Sprintf(`mixed-port: %d
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: silent
proxies:
%s%s%srules:
  - MATCH,node-h2
`, mixedPort,
		proxyYAMLBlock(h2Srv, "node-h2"),
		proxyYAMLBlock(xmineSrv, "node-xmine"),
		proxyYAMLBlock(xdropSrv, "node-xdrop"),
	))

	cfg, err := ParseWithBytes(cfgYAML)
	if err != nil {
		t.Fatalf("ParseWithBytes: %v", err)
	}
	ApplyConfig(cfg, true)

	// Exercise all 3 real proxies so every transport has an established session.
	proxies := tunnel.Proxies()
	for _, tc := range []struct {
		name    string
		timeout time.Duration
	}{
		{"node-h2", 10 * time.Second},
		{"node-xmine", 10 * time.Second},
		{"node-xdrop", 20 * time.Second},
	} {
		p, ok := proxies[tc.name]
		if !ok {
			t.Fatalf("proxy %s missing from tunnel", tc.name)
		}
		ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
		conn, derr := p.DialContext(ctx, &C.Metadata{Host: "127.0.0.1", DstPort: uint16(echoPort)})
		cancel()
		if derr != nil {
			t.Fatalf("DialContext(%s): %v", tc.name, derr)
		}
		msg := []byte("shutdown-check-" + tc.name)
		if _, werr := conn.Write(msg); werr != nil {
			_ = conn.Close()
			t.Fatalf("Write(%s): %v", tc.name, werr)
		}
		reply := make([]byte, len(msg))
		_ = conn.SetReadDeadline(time.Now().Add(tc.timeout))
		if _, rerr := io.ReadFull(conn, reply); rerr != nil {
			_ = conn.Close()
			t.Fatalf("ReadFull(%s): %v", tc.name, rerr)
		}
		if !bytes.Equal(reply, msg) {
			_ = conn.Close()
			t.Fatalf("echo mismatch on %s: got %q want %q", tc.name, reply, msg)
		}
		_ = conn.Close()
	}

	start := time.Now()
	Shutdown()
	if elapsed := time.Since(start); elapsed > xwallShutdownCloseTimeout+2*time.Second {
		t.Fatalf("Shutdown() took %v, expected <= %v", elapsed, xwallShutdownCloseTimeout+2*time.Second)
	}

	h2Srv.waitStatsZero(t, 5*time.Second)
	xmineSrv.waitStatsZero(t, 5*time.Second)
	xdropSrv.waitStatsZero(t, 5*time.Second)
	xdropSrv.s3Mock.waitZeroObjects(t, 5*time.Second)
}

func TestXwallThreeTransportsConcurrentSoak(t *testing.T) {
	h2Srv := startLocalXwallServer(t, "h2")
	xmineSrv := startLocalXwallServer(t, "xmine")
	xdropSrv := startLocalXwallServer(t, "xdrop")

	_, tcpEchoPort := startTCPEchoServer(t)
	udpEchoAddrStr, udpEchoPort := startUDPEchoServer(t)
	udpDstAddr, err := net.ResolveUDPAddr("udp", udpEchoAddrStr)
	if err != nil {
		t.Fatalf("resolve udp echo addr: %v", err)
	}
	_, mixedPort := reserveLoopbackAddr(t)

	cfgYAML := []byte(fmt.Sprintf(`mixed-port: %d
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: silent
proxies:
%s%s%srules:
  - MATCH,soak-h2
`, mixedPort,
		proxyYAMLBlock(h2Srv, "soak-h2"),
		proxyYAMLBlock(xmineSrv, "soak-xmine"),
		proxyYAMLBlock(xdropSrv, "soak-xdrop"),
	))

	cfg, err := ParseWithBytes(cfgYAML)
	if err != nil {
		t.Fatalf("ParseWithBytes: %v", err)
	}
	ApplyConfig(cfg, true)
	defer Shutdown()

	proxies := tunnel.Proxies()
	errCh := make(chan error, 12)
	var wg sync.WaitGroup

	runTCP := func(proxyName string, payloadSize int, streams int, timeout time.Duration) {
		defer wg.Done()
		p := proxies[proxyName]
		for i := 0; i < streams; i++ {
			data := make([]byte, payloadSize)
			for j := range data {
				data[j] = byte((j*13 + i*7 + len(proxyName)) & 0xff)
			}
			wantHash := sha256.Sum256(data)

			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			conn, derr := p.DialContext(ctx, &C.Metadata{Host: "127.0.0.1", DstPort: uint16(tcpEchoPort)})
			cancel()
			if derr != nil {
				errCh <- fmt.Errorf("%s tcp stream #%d dial: %w", proxyName, i, derr)
				return
			}
			_ = conn.SetDeadline(time.Now().Add(timeout))
			writeDone := make(chan error, 1)
			go func() {
				_, werr := conn.Write(data)
				writeDone <- werr
			}()
			got := make([]byte, payloadSize)
			if _, rerr := io.ReadFull(conn, got); rerr != nil {
				_ = conn.Close()
				errCh <- fmt.Errorf("%s tcp stream #%d read: %w", proxyName, i, rerr)
				return
			}
			if werr := <-writeDone; werr != nil {
				_ = conn.Close()
				errCh <- fmt.Errorf("%s tcp stream #%d write: %w", proxyName, i, werr)
				return
			}
			_ = conn.Close()
			if gotHash := sha256.Sum256(got); gotHash != wantHash {
				errCh <- fmt.Errorf("%s tcp stream #%d sha256 mismatch", proxyName, i)
				return
			}
		}
	}

	runUDP := func(proxyName string, packets int, timeout time.Duration) {
		defer wg.Done()
		p := proxies[proxyName]
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		pc, perr := p.ListenPacketContext(ctx, &C.Metadata{Host: "127.0.0.1", DstPort: udpEchoPort})
		cancel()
		if perr != nil {
			errCh <- fmt.Errorf("%s udp open: %w", proxyName, perr)
			return
		}
		defer func() { _ = pc.Close() }()
		buf := make([]byte, 2048)
		for i := 0; i < packets; i++ {
			msg := []byte(fmt.Sprintf("udp-%s-%d", proxyName, i))
			if _, werr := pc.WriteTo(msg, udpDstAddr); werr != nil {
				errCh <- fmt.Errorf("%s udp pkt #%d write: %w", proxyName, i, werr)
				return
			}
			_ = pc.SetReadDeadline(time.Now().Add(timeout))
			n, _, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				errCh <- fmt.Errorf("%s udp pkt #%d read: %w", proxyName, i, rerr)
				return
			}
			if !bytes.Equal(buf[:n], msg) {
				errCh <- fmt.Errorf("%s udp pkt #%d mismatch: got %q want %q", proxyName, i, buf[:n], msg)
				return
			}
		}
	}

	wg.Add(6)
	go runTCP("soak-h2", 64*1024, 3, 15*time.Second)
	go runTCP("soak-xmine", 64*1024, 3, 15*time.Second)
	go runTCP("soak-xdrop", 16*1024, 2, 25*time.Second)
	go runUDP("soak-h2", 4, 15*time.Second)
	go runUDP("soak-xmine", 4, 15*time.Second)
	go runUDP("soak-xdrop", 2, 25*time.Second)

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestShutdownWithEmptyAdapterRegistry(t *testing.T) {
	prevProxies := tunnel.Proxies()
	prevProviders := tunnel.Providers()
	defer tunnel.UpdateProxies(prevProxies, prevProviders)

	tunnel.UpdateProxies(map[string]C.Proxy{}, map[string]P.ProxyProvider{})

	start := time.Now()
	Shutdown()
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Shutdown() with empty registry took %v, expected immediate", elapsed)
	}
}

func TestAsyncCloserEmptyQueue(t *testing.T) {
	closer := newXwallAsyncCloser(4)
	closer.enqueue(nil)
	closer.enqueue([]C.ProxyAdapter{})
	closer.enqueue([]C.ProxyAdapter{nil})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	closer.wait(ctx)
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("wait() on empty async closer took %v, expected immediate", elapsed)
	}
}

func buildProviderReloadConfigYAML(mixedPort int, subFilePath string) []byte {
	return []byte(fmt.Sprintf(`mixed-port: %d
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: silent
proxy-providers:
  sub-xwall:
    type: file
    path: "%s"
proxy-groups:
  - name: PROXY
    type: select
    use:
      - sub-xwall
rules:
  - MATCH,PROXY
`, mixedPort, filepath.ToSlash(subFilePath)))
}

func TestXwallRealServerHitlessReloadProxyProvidersAndSelect(t *testing.T) {
	const totalBytes = 4 * 1024 * 1024 // 4 MiB
	const chunkSize = 64 * 1024        // 64 KiB (64 chunks)
	const chunkDelay = 95 * time.Millisecond

	payload := make([]byte, totalBytes)
	for i := range payload {
		payload[i] = byte((i*29 + 11) & 0xff)
	}
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	originLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen origin: %v", err)
	}
	defer func() { _ = originLn.Close() }()

	originSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(totalBytes))
			flusher, _ := w.(http.Flusher)
			for off := 0; off < totalBytes; off += chunkSize {
				end := off + chunkSize
				if end > totalBytes {
					end = totalBytes
				}
				if _, werr := w.Write(payload[off:end]); werr != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
				time.Sleep(chunkDelay)
			}
		}),
	}
	go func() { _ = originSrv.Serve(originLn) }()
	defer func() { _ = originSrv.Close() }()

	targetURL := "http://" + originLn.Addr().String() + "/4mb-provider.bin"

	for _, transport := range []string{"h2", "xmine"} {
		transport := transport
		t.Run(transport, func(t *testing.T) {
			srv := startLocalXwallServer(t, transport)
			_, mixedPort := reserveLoopbackAddr(t)

			subDir, err := os.MkdirTemp(C.Path.HomeDir(), "sub-"+transport+"-*")
			if err != nil {
				t.Fatalf("create provider dir: %v", err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(subDir) })

			subPath := filepath.Join(subDir, "sub-"+transport+".yaml")
			subYAML := []byte("proxies:\n" + proxyYAMLBlock(srv, "prov-"+transport))
			if err := os.WriteFile(subPath, subYAML, 0o600); err != nil {
				t.Fatalf("write provider file: %v", err)
			}

			cfgYAML := buildProviderReloadConfigYAML(mixedPort, subPath)
			cfg1, err := ParseWithBytes(cfgYAML)
			if err != nil {
				t.Fatalf("ParseWithBytes(1): %v", err)
			}
			ApplyConfig(cfg1, true)
			defer Shutdown()

			proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort))
			httpClient := &http.Client{
				Transport: &http.Transport{
					Proxy: http.ProxyURL(proxyURL),
				},
				Timeout: 30 * time.Second,
			}

			resp, err := httpClient.Get(targetURL)
			if err != nil {
				t.Fatalf("GET %s via provider %s: %v", targetURL, transport, err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("unexpected HTTP status %d", resp.StatusCode)
			}

			var reloadTriggered atomic.Bool
			reloadDone := make(chan error, 1)
			hasher := sha256.New()
			buf := make([]byte, 32*1024)
			var readBytes int64
			start := time.Now()

			for {
				n, rerr := resp.Body.Read(buf)
				if n > 0 {
					_, _ = hasher.Write(buf[:n])
					readBytes += int64(n)
					if readBytes >= 256*1024 && reloadTriggered.CompareAndSwap(false, true) {
						go func() {
							// Storm of 5 rapid ApplyConfig(force=true) reloads while streaming.
							for i := 0; i < 5; i++ {
								cfgNext, perr := ParseWithBytes(cfgYAML)
								if perr != nil {
									reloadDone <- fmt.Errorf("reload #%d ParseWithBytes: %w", i+1, perr)
									return
								}
								ApplyConfig(cfgNext, true)
							}
							reloadDone <- nil
						}()
					}
				}
				if rerr == io.EOF {
					break
				}
				if rerr != nil {
					t.Fatalf("provider %s stream broken at %d/%d bytes after %v: %v", transport, readBytes, totalBytes, time.Since(start), rerr)
				}
			}

			if !reloadTriggered.Load() {
				t.Fatalf("provider %s reload was never triggered (readBytes=%d < 256 KiB)", transport, readBytes)
			}
			select {
			case err := <-reloadDone:
				if err != nil {
					t.Fatalf("provider reload storm failed: %v", err)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("provider %s timed out waiting for reload storm completion", transport)
			}
			if readBytes != totalBytes {
				t.Fatalf("provider %s short read: got %d bytes, want %d", transport, readBytes, totalBytes)
			}
			gotHex := hex.EncodeToString(hasher.Sum(nil))
			if gotHex != wantHex {
				t.Fatalf("provider %s SHA-256 mismatch: got %s, want %s", transport, gotHex, wantHex)
			}

			_ = resp.Body.Close()
			httpClient.CloseIdleConnections()
			srv.waitStatsZero(t, 5*time.Second)
		})
	}
}

func TestAsyncCloserShutdownCancelsQueuedGeneration(t *testing.T) {
	const (
		maxWorkers = 8
		total      = 20
	)
	closer := newXwallAsyncCloser(maxWorkers)
	closer.drainGrace = 30 * time.Second

	startedCh := make(chan struct{}, total)
	var waitCalled atomic.Bool
	var liveAfterWait atomic.Int32
	var cancelledCount atomic.Int32

	adapters := make([]C.ProxyAdapter, total)
	for i := 0; i < total; i++ {
		adapters[i] = &mockDrainableXwallAdapter{
			onDrain: func(ctx context.Context) error {
				startedCh <- struct{}{}
				if waitCalled.Load() && ctx.Err() == nil {
					liveAfterWait.Add(1)
				}
				<-ctx.Done()
				cancelledCount.Add(1)
				return nil
			},
		}
	}

	closer.enqueue(adapters)

	// Wait until all 8 workers are actively draining, leaving 12 tasks queued.
	for i := 0; i < maxWorkers; i++ {
		select {
		case <-startedCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for worker #%d to start draining", i)
		}
	}

	waitCalled.Store(true)
	start := time.Now()
	wctx, wcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer wcancel()
	closer.wait(wctx)
	elapsed := time.Since(start)

	if elapsed > 250*time.Millisecond {
		t.Fatalf("wait() took %v, want < 250ms for all %d adapters", elapsed, total)
	}
	if got := cancelledCount.Load(); got != total {
		t.Fatalf("cancelledCount = %d, want %d", got, total)
	}
	if got := liveAfterWait.Load(); got != 0 {
		t.Fatalf("%d queued task(s) received a live uncancelled context after wait()", got)
	}

	// Verify a future post-wait enqueue gets a fresh live generation context.
	freshLive := make(chan bool, 1)
	freshRelease := make(chan struct{})
	fresh := &mockDrainableXwallAdapter{
		onDrain: func(ctx context.Context) error {
			freshLive <- (ctx.Err() == nil)
			select {
			case <-freshRelease:
			case <-ctx.Done():
			}
			return nil
		},
	}
	closer.enqueue([]C.ProxyAdapter{fresh})
	select {
	case isLive := <-freshLive:
		if !isLive {
			t.Fatal("post-wait enqueued adapter unexpectedly received a cancelled context")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for post-wait adapter")
	}
	close(freshRelease)
	wctx2, wcancel2 := context.WithTimeout(context.Background(), time.Second)
	defer wcancel2()
	closer.wait(wctx2)
}

func TestAsyncCloserShutdownAfterActiveCloseTimeout(t *testing.T) {
	// Ensure any leftover drains are flushed before starting.
	preCtx, preCancel := context.WithTimeout(context.Background(), time.Second)
	replacedXwallCloser.wait(preCtx)
	preCancel()

	drainStarted := make(chan struct{})
	drainFinished := make(chan struct{})
	var replacedCancelled atomic.Bool

	queued := &mockDrainableXwallAdapter{
		onDrain: func(ctx context.Context) error {
			close(drainStarted)
			<-ctx.Done()
			replacedCancelled.Store(true)
			close(drainFinished)
			return nil
		},
	}
	replacedXwallCloser.enqueue([]C.ProxyAdapter{queued})
	select {
	case <-drainStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("queued replaced adapter did not start draining")
	}

	releaseActive := make(chan struct{})
	activeExited := make(chan struct{})
	defer func() {
		close(releaseActive)
		<-activeExited
	}()

	hangingActive := &mockXwallAdapter{
		onClose: func() error {
			defer close(activeExited)
			<-releaseActive
			return nil
		},
	}

	start := time.Now()
	closeXwallAdaptersWithTimeout([]C.ProxyAdapter{hangingActive}, 120*time.Millisecond)
	elapsed := time.Since(start)
	if elapsed < 100*time.Millisecond || elapsed > time.Second {
		t.Fatalf("closeXwallAdaptersWithTimeout elapsed=%v, want bounded around 120ms", elapsed)
	}

	select {
	case <-drainFinished:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("queued replaced adapter was not cancelled when active adapter close timed out")
	}
	if !replacedCancelled.Load() {
		t.Fatal("expected replaced adapter drain context to be cancelled")
	}
}

func TestApplyConfigReloadStormWithActiveAdapters(t *testing.T) {
	srv := startLocalXwallServer(t, "h2")
	_, echoPort := startTCPEchoServer(t)
	_, mixedPort := reserveLoopbackAddr(t)

	cfgYAML := buildReloadConfigYAML(mixedPort, srv, "storm-h2")
	cfg1, err := ParseWithBytes(cfgYAML)
	if err != nil {
		t.Fatalf("ParseWithBytes(1): %v", err)
	}
	ApplyConfig(cfg1, true)
	defer Shutdown()

	p, ok := tunnel.Proxies()["storm-h2"]
	if !ok {
		t.Fatal("storm-h2 missing from tunnel.Proxies()")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	conn, err := p.DialContext(ctx, &C.Metadata{Host: "127.0.0.1", DstPort: uint16(echoPort)})
	cancel()
	if err != nil {
		t.Fatalf("DialContext(storm-h2): %v", err)
	}

	// Verify active stream survives a storm of 5 rapid ApplyConfig(force=true) reloads.
	for i := 0; i < 5; i++ {
		cfgNext, perr := ParseWithBytes(cfgYAML)
		if perr != nil {
			_ = conn.Close()
			t.Fatalf("reload #%d ParseWithBytes: %v", i+1, perr)
		}
		ApplyConfig(cfgNext, true)

		msg := []byte(fmt.Sprintf("reload-storm-round-%d", i+1))
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, werr := conn.Write(msg); werr != nil {
			_ = conn.Close()
			t.Fatalf("write after reload #%d failed: %v", i+1, werr)
		}
		reply := make([]byte, len(msg))
		if _, rerr := io.ReadFull(conn, reply); rerr != nil {
			_ = conn.Close()
			t.Fatalf("read after reload #%d failed: %v", i+1, rerr)
		}
		if !bytes.Equal(reply, msg) {
			_ = conn.Close()
			t.Fatalf("echo mismatch after reload #%d: got %q want %q", i+1, reply, msg)
		}
	}

	_ = conn.Close()
	Shutdown()
	srv.waitStatsZero(t, 5*time.Second)
}
