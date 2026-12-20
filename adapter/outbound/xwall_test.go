package outbound_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	"github.com/redwall-core/xwall/v2/pkg/xwallclient"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	xwallTestPSK   = "7kP2mN9vQ4wR8tX1yZ5bC0dF3gH6jL_aS-eU1iO4pM8"
	xwallTestPBK   = "JAeaYRmFb4T28IQIIr8kvRwxfpWJr0-LURKgJqtH-wM"
	xwallTestPinUp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	xwallTestPinDL = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func xwallBaseMapping() map[string]any {
	return map[string]any{
		"name":       "test-xwall",
		"type":       "xwall",
		"server":     "example.com",
		"port":       443,
		"psk":        xwallTestPSK,
		"public-key": xwallTestPBK,
		"path":       "/v1/test-tun",
	}
}

func TestParseProxyXwall(t *testing.T) {
	t.Run("public-key", func(t *testing.T) {
		proxy, err := adapter.ParseProxy(xwallBaseMapping())
		require.NoError(t, err)
		require.NotNil(t, proxy)
		assert.Equal(t, C.Xwall, proxy.Type())
		assert.Equal(t, "test-xwall", proxy.Name())
		assert.Equal(t, "example.com:443", proxy.Addr())
		assert.True(t, proxy.SupportUDP(), "udp must default to true")
		assert.NoError(t, proxy.Close())
	})

	t.Run("pbk alias", func(t *testing.T) {
		mapping := xwallBaseMapping()
		delete(mapping, "public-key")
		mapping["pbk"] = xwallTestPBK
		proxy, err := adapter.ParseProxy(mapping)
		require.NoError(t, err)
		assert.Equal(t, C.Xwall, proxy.Type())
		assert.NoError(t, proxy.Close())
	})

	t.Run("matching public-key and pbk", func(t *testing.T) {
		mapping := xwallBaseMapping()
		mapping["pbk"] = xwallTestPBK
		proxy, err := adapter.ParseProxy(mapping)
		require.NoError(t, err)
		assert.NoError(t, proxy.Close())
	})

	t.Run("full options", func(t *testing.T) {
		mapping := xwallBaseMapping()
		mapping["h2-mode"] = "split"
		mapping["split-path"] = "/v1/split-post"
		mapping["downlink-addr"] = "dl.example.com:8443"
		mapping["downlink-sni"] = "dl-edge.example.com"
		mapping["tls-cert-sha256"] = xwallTestPinUp
		mapping["downlink-tls-cert-sha256"] = xwallTestPinDL
		mapping["idle-pool-timeout"] = "0s"
		mapping["pool-size"] = 5
		mapping["h2-streams"] = 3
		mapping["client-fingerprint"] = "firefox"
		mapping["cipher"] = "aes-256-gcm"
		mapping["skip-cert-verify"] = true
		mapping["sni"] = "www.example.com"
		proxy, err := adapter.ParseProxy(mapping)
		require.NoError(t, err)
		assert.Equal(t, C.Xwall, proxy.Type())
		assert.NoError(t, proxy.Close())
	})

	t.Run("packet-up mode options", func(t *testing.T) {
		mapping := xwallBaseMapping()
		mapping["h2-mode"] = "packet-up"
		mapping["split-path"] = "/v1/pkt-post"
		mapping["downlink-addr"] = "dl.example.com:8443"
		mapping["downlink-sni"] = "dl-edge.example.com"
		mapping["max-each-post-bytes"] = 524288
		mapping["packet-up-concurrency"] = 3
		proxy, err := adapter.ParseProxy(mapping)
		require.NoError(t, err)
		assert.Equal(t, C.Xwall, proxy.Type())
		assert.NoError(t, proxy.Close())

		m2 := xwallBaseMapping()
		m2["mode"] = "packet-up"
		proxy2, err := adapter.ParseProxy(m2)
		require.NoError(t, err)
		assert.NoError(t, proxy2.Close())
	})

	t.Run("split-mode mode and fingerprint aliases", func(t *testing.T) {
		mapping := xwallBaseMapping()
		mapping["split-mode"] = true
		mapping["fingerprint"] = "safari"
		proxy, err := adapter.ParseProxy(mapping)
		require.NoError(t, err)
		assert.NoError(t, proxy.Close())

		m2 := xwallBaseMapping()
		m2["mode"] = "split"
		proxy2, err := adapter.ParseProxy(m2)
		require.NoError(t, err)
		assert.NoError(t, proxy2.Close())
	})

	t.Run("explicit udp true", func(t *testing.T) {
		mapping := xwallBaseMapping()
		mapping["udp"] = true
		proxy, err := adapter.ParseProxy(mapping)
		require.NoError(t, err)
		assert.True(t, proxy.SupportUDP())
		assert.NoError(t, proxy.Close())
	})

	t.Run("negative idle-pool-timeout rejected", func(t *testing.T) {
		mapping := xwallBaseMapping()
		mapping["idle-pool-timeout"] = "-1s"
		proxy, err := adapter.ParseProxy(mapping)
		assert.Error(t, err)
		assert.Nil(t, proxy)
	})

	t.Run("explicit udp false", func(t *testing.T) {
		mapping := xwallBaseMapping()
		mapping["udp"] = false
		proxy, err := adapter.ParseProxy(mapping)
		require.NoError(t, err)
		assert.False(t, proxy.SupportUDP())
		assert.NoError(t, proxy.Close())
	})

	t.Run("ipv6 server with sni", func(t *testing.T) {
		mapping := xwallBaseMapping()
		mapping["server"] = "2001:db8::1"
		mapping["sni"] = "edge.example.com"
		proxy, err := adapter.ParseProxy(mapping)
		require.NoError(t, err)
		assert.Equal(t, "[2001:db8::1]:443", proxy.Addr())
		assert.NoError(t, proxy.Close())
	})

	t.Run("positive idle-pool-timeout", func(t *testing.T) {
		for _, value := range []string{"120s", "2m", "1500ms"} {
			mapping := xwallBaseMapping()
			mapping["idle-pool-timeout"] = value
			proxy, err := adapter.ParseProxy(mapping)
			require.NoError(t, err, value)
			assert.NoError(t, proxy.Close())
		}
	})
}

func TestParseProxyXwallInvalid(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(mapping map[string]any)
	}{
		{"missing psk", func(m map[string]any) { delete(m, "psk") }},
		{"missing public-key and pbk", func(m map[string]any) { delete(m, "public-key") }},
		{"missing path", func(m map[string]any) { delete(m, "path") }},
		{"relative path", func(m map[string]any) { m["path"] = "no-leading-slash" }},
		{"ip literal without sni", func(m map[string]any) { m["server"] = "198.51.100.1" }},
		{"conflict public-key and pbk", func(m map[string]any) { m["pbk"] = "P8Z5zXprZoxhqRM5Er8yuwP8Z5zXprZoxhqRM5Er8yu" }},
		{"conflict h2-mode and split-mode", func(m map[string]any) { m["h2-mode"] = "stream"; m["split-mode"] = true }},
		{"conflict packet-up and split-mode", func(m map[string]any) { m["h2-mode"] = "packet-up"; m["split-mode"] = true }},
		{"conflict h2-mode and mode", func(m map[string]any) { m["h2-mode"] = "stream"; m["mode"] = "split" }},
		{"max-each-post-bytes without packet-up", func(m map[string]any) { m["h2-mode"] = "split"; m["max-each-post-bytes"] = 262144 }},
		{"max-each-post-bytes below min", func(m map[string]any) { m["h2-mode"] = "packet-up"; m["max-each-post-bytes"] = 65535 }},
		{"max-each-post-bytes above max", func(m map[string]any) { m["h2-mode"] = "packet-up"; m["max-each-post-bytes"] = (4 << 20) + 1 }},
		{"packet-up-concurrency without packet-up", func(m map[string]any) { m["h2-mode"] = "stream"; m["packet-up-concurrency"] = 2 }},
		{"packet-up-concurrency negative", func(m map[string]any) { m["h2-mode"] = "packet-up"; m["packet-up-concurrency"] = -1 }},
		{"packet-up-concurrency above max", func(m map[string]any) { m["h2-mode"] = "packet-up"; m["packet-up-concurrency"] = 5 }},
		{"16-byte legacy psk rejected", func(m map[string]any) { m["psk"] = "il-biE6L-33kFOfQb9keGw" }},
		{"conflict client-fingerprint and fingerprint", func(m map[string]any) {
			m["client-fingerprint"] = "chrome"
			m["fingerprint"] = "firefox"
		}},
		{"invalid h2-mode", func(m map[string]any) { m["h2-mode"] = "quic" }},
		{"invalid h2-streams", func(m map[string]any) { m["h2-streams"] = 5 }},
		{"invalid cipher", func(m map[string]any) { m["cipher"] = "rc4" }},
		{"invalid fingerprint", func(m map[string]any) { m["client-fingerprint"] = "edge" }},
		{"invalid idle-pool-timeout", func(m map[string]any) { m["idle-pool-timeout"] = "abc" }},
		{"missing server", func(m map[string]any) { delete(m, "server") }},
		{"zero port", func(m map[string]any) { m["port"] = 0 }},
		{"port out of range", func(m map[string]any) { m["port"] = 65536 }},
		{"malformed psk", func(m map[string]any) { m["psk"] = "not-base64!!" }},
		{"wrong size psk", func(m map[string]any) { m["psk"] = "AAAA" }},
		{"malformed public-key", func(m map[string]any) { m["public-key"] = "not-base64!!" }},
		{"pool-size out of range", func(m map[string]any) { m["pool-size"] = 17 }},
		{"downlink-addr without split", func(m map[string]any) { m["downlink-addr"] = "dl.example.com:8443" }},
		{"invalid downlink-addr", func(m map[string]any) { m["h2-mode"] = "split"; m["downlink-addr"] = "no-port" }},
		{"invalid tls-cert-sha256 short", func(m map[string]any) { m["tls-cert-sha256"] = "abcd" }},
		{"invalid tls-cert-sha256 non-hex", func(m map[string]any) {
			m["tls-cert-sha256"] = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
		}},
		{"downlink-sni without downlink-addr", func(m map[string]any) {
			m["h2-mode"] = "split"
			m["downlink-sni"] = "dl.example.com"
		}},
		{"downlink-tls-cert-sha256 without downlink-addr", func(m map[string]any) {
			m["h2-mode"] = "split"
			m["downlink-tls-cert-sha256"] = xwallTestPinDL
		}},
		{"invalid downlink-sni ip literal", func(m map[string]any) {
			m["h2-mode"] = "split"
			m["downlink-addr"] = "dl.example.com:8443"
			m["downlink-sni"] = "198.51.100.1"
		}},
		{"invalid downlink-tls-cert-sha256", func(m map[string]any) {
			m["h2-mode"] = "split"
			m["downlink-addr"] = "dl.example.com:8443"
			m["downlink-tls-cert-sha256"] = "not-a-sha256"
		}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			mapping := xwallBaseMapping()
			testCase.mutate(mapping)
			proxy, err := adapter.ParseProxy(mapping)
			assert.Error(t, err)
			assert.Nil(t, proxy)
		})
	}
}

func TestXwallCloseIdempotent(t *testing.T) {
	proxy, err := adapter.ParseProxy(xwallBaseMapping())
	require.NoError(t, err)

	require.NoError(t, proxy.Close())
	require.NoError(t, proxy.Close())

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = proxy.Close()
		}()
	}
	wg.Wait()
}

func TestXwallDialAfterClose(t *testing.T) {
	proxy, err := adapter.ParseProxy(xwallBaseMapping())
	require.NoError(t, err)
	require.NoError(t, proxy.Close())

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	metadata := &C.Metadata{
		Host:    "example.org",
		DstPort: 443,
		NetWork: C.TCP,
	}
	conn, err := proxy.DialContext(ctx, metadata)
	assert.Error(t, err)
	assert.Nil(t, conn)

	pc, err := proxy.ListenPacketContext(ctx, metadata)
	assert.Error(t, err)
	assert.Nil(t, pc)
}

func TestXwallUDPDisabled(t *testing.T) {
	mapping := xwallBaseMapping()
	mapping["udp"] = false
	proxy, err := adapter.ParseProxy(mapping)
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, proxy.Close())
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	metadata := &C.Metadata{
		Host:    "example.org",
		DstPort: 443,
		NetWork: C.UDP,
	}
	pc, err := proxy.ListenPacketContext(ctx, metadata)
	assert.Error(t, err)
	assert.Nil(t, pc)
}

func TestXwallConcurrentCloseAndDial(t *testing.T) {
	proxy, err := adapter.ParseProxy(xwallBaseMapping())
	require.NoError(t, err)

	metadata := &C.Metadata{
		Host:    "192.0.2.1", // TEST-NET-1, dial fails fast without a server
		DstPort: 443,
		NetWork: C.TCP,
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			conn, err := proxy.DialContext(ctx, metadata)
			if err == nil && conn != nil {
				_ = conn.Close()
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = proxy.Close()
		}()
	}
	wg.Wait()
}

func TestParseProxyXwallXDrop(t *testing.T) {
	t.Run("s3 full options", func(t *testing.T) {
		mapping := map[string]any{
			"name":       "test-xdrop-s3",
			"type":       "xwall",
			"transport":  "xdrop",
			"psk":        xwallTestPSK,
			"public-key": xwallTestPBK,
			"xdrop": map[string]any{
				"backend":          "s3",
				"preset":           "balanced",
				"endpoint":         "https://storage.yandexcloud.net",
				"region":           "ru-central1",
				"bucket":           "example-bucket",
				"prefix":           "sync",
				"access-key":       "YOUR_ACCESS_KEY",
				"secret-key":       "YOUR_SECRET_KEY",
				"session-token":    "YOUR_SESSION_TOKEN",
				"path-style":       true,
				"fronting-addr":    "198.51.100.10",
				"fronting-port":    443,
				"segment-bytes":    524288,
				"send-interval-ms": 150,
				"active-poll-ms":   200,
				"wake-max-poll-ms": 2500,
				"sleep-poll-ms":    10000,
				"sleep-after-sec":  45,
				"concurrency":      2,
				"poll-jitter-pct":  25,
				"night-hours":      "23:00-07:00",
				"night-utc-offset": 3,
				"night-scale":      3,
				"discovery-mode":   "auto",
			},
		}
		proxy, err := adapter.ParseProxy(mapping)
		require.NoError(t, err)
		require.NotNil(t, proxy)
		assert.Equal(t, C.Xwall, proxy.Type())
		assert.Equal(t, "xdrop:s3", proxy.Addr())
		assert.True(t, proxy.SupportUDP())
		assert.NoError(t, proxy.Close())
	})

	t.Run("gdrive full options", func(t *testing.T) {
		mapping := map[string]any{
			"name":       "test-xdrop-gdrive",
			"type":       "xwall",
			"transport":  "xdrop",
			"psk":        xwallTestPSK,
			"public-key": xwallTestPBK,
			"xdrop": map[string]any{
				"backend":          "gdrive",
				"preset":           "eco",
				"prefix":           "sync",
				"folder-id":        "YOUR_GDRIVE_FOLDER_ID",
				"client-id":        "YOUR_OAUTH_CLIENT_ID.apps.googleusercontent.com",
				"client-secret":    "YOUR_OAUTH_CLIENT_SECRET",
				"refresh-token":    "YOUR_OAUTH_REFRESH_TOKEN",
				"fronting-addr":    "198.51.100.20",
				"fronting-port":    443,
				"poll-jitter-pct":  0,
				"night-hours":      "23:00-07:00",
				"night-utc-offset": 3,
				"night-scale":      2,
				"discovery-mode":   "get",
			},
		}
		proxy, err := adapter.ParseProxy(mapping)
		require.NoError(t, err)
		require.NotNil(t, proxy)
		assert.Equal(t, C.Xwall, proxy.Type())
		assert.Equal(t, "xdrop:gdrive", proxy.Addr())
		assert.NoError(t, proxy.Close())
	})

	t.Run("invalid xdrop configs", func(t *testing.T) {
		badCases := []struct {
			name    string
			mapping map[string]any
		}{
			{
				name: "missing xdrop block",
				mapping: map[string]any{
					"name":       "bad-1",
					"type":       "xwall",
					"transport":  "xdrop",
					"psk":        xwallTestPSK,
					"public-key": xwallTestPBK,
				},
			},
			{
				name: "s3 missing bucket",
				mapping: map[string]any{
					"name":       "bad-2",
					"type":       "xwall",
					"transport":  "xdrop",
					"psk":        xwallTestPSK,
					"public-key": xwallTestPBK,
					"xdrop": map[string]any{
						"backend":    "s3",
						"endpoint":   "https://storage.yandexcloud.net",
						"region":     "ru-central1",
						"access-key": "YOUR_ACCESS_KEY",
						"secret-key": "YOUR_SECRET_KEY",
					},
				},
			},
			{
				name: "gdrive missing refresh-token",
				mapping: map[string]any{
					"name":       "bad-3",
					"type":       "xwall",
					"transport":  "xdrop",
					"psk":        xwallTestPSK,
					"public-key": xwallTestPBK,
					"xdrop": map[string]any{
						"backend":       "gdrive",
						"folder-id":     "YOUR_GDRIVE_FOLDER_ID",
						"client-id":     "YOUR_OAUTH_CLIENT_ID",
						"client-secret": "YOUR_OAUTH_CLIENT_SECRET",
					},
				},
			},
			{
				name: "invalid poll-jitter-pct",
				mapping: map[string]any{
					"name":       "bad-4",
					"type":       "xwall",
					"transport":  "xdrop",
					"psk":        xwallTestPSK,
					"public-key": xwallTestPBK,
					"xdrop": map[string]any{
						"backend":         "s3",
						"endpoint":        "https://storage.yandexcloud.net",
						"region":          "ru-central1",
						"bucket":          "example-bucket",
						"access-key":      "YOUR_ACCESS_KEY",
						"secret-key":      "YOUR_SECRET_KEY",
						"poll-jitter-pct": 80,
					},
				},
			},
			{
				name: "xdrop block without transport xdrop",
				mapping: map[string]any{
					"name":       "bad-5",
					"type":       "xwall",
					"server":     "example.com",
					"port":       443,
					"path":       "/v1/test-tun",
					"psk":        xwallTestPSK,
					"public-key": xwallTestPBK,
					"xdrop": map[string]any{
						"backend":    "s3",
						"endpoint":   "https://storage.yandexcloud.net",
						"region":     "ru-central1",
						"bucket":     "example-bucket",
						"access-key": "YOUR_ACCESS_KEY",
						"secret-key": "YOUR_SECRET_KEY",
					},
				},
			},
			{
				name: "token-tls-cert-sha256 rejected on s3",
				mapping: map[string]any{
					"name":       "bad-6",
					"type":       "xwall",
					"transport":  "xdrop",
					"psk":        xwallTestPSK,
					"public-key": xwallTestPBK,
					"xdrop": map[string]any{
						"backend":               "s3",
						"endpoint":              "https://storage.yandexcloud.net",
						"region":                "ru-central1",
						"bucket":                "example-bucket",
						"access-key":            "YOUR_ACCESS_KEY",
						"secret-key":            "YOUR_SECRET_KEY",
						"token-tls-cert-sha256": xwallTestPinDL,
					},
				},
			},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				proxy, err := adapter.ParseProxy(tc.mapping)
				assert.Error(t, err)
				assert.Nil(t, proxy)
			})
		}
	})

	t.Run("gdrive with separate token-tls-cert-sha256", func(t *testing.T) {
		mapping := map[string]any{
			"name":       "xwall-xdrop-gdrive-pins",
			"type":       "xwall",
			"transport":  "xdrop",
			"psk":        xwallTestPSK,
			"public-key": xwallTestPBK,
			"xdrop": map[string]any{
				"backend":               "gdrive",
				"folder-id":             "YOUR_GDRIVE_FOLDER_ID",
				"client-id":             "YOUR_OAUTH_CLIENT_ID",
				"client-secret":         "YOUR_OAUTH_CLIENT_SECRET",
				"refresh-token":         "YOUR_OAUTH_REFRESH_TOKEN",
				"tls-cert-sha256":       xwallTestPinUp,
				"token-tls-cert-sha256": xwallTestPinDL,
			},
		}
		proxy, err := adapter.ParseProxy(mapping)
		require.NoError(t, err)
		require.NotNil(t, proxy)
		assert.NoError(t, proxy.Close())
	})

	t.Run("xdrop max-rate-mbps valid and bounds", func(t *testing.T) {
		validMapping := map[string]any{
			"name":       "xwall-xdrop-rate-limit",
			"type":       "xwall",
			"transport":  "xdrop",
			"psk":        xwallTestPSK,
			"public-key": xwallTestPBK,
			"xdrop": map[string]any{
				"backend":       "s3",
				"endpoint":      "https://storage.yandexcloud.net",
				"region":        "ru-central1",
				"bucket":        "example-bucket",
				"access-key":    "YOUR_ACCESS_KEY",
				"secret-key":    "YOUR_SECRET_KEY",
				"max-rate-mbps": 25,
			},
		}
		proxy, err := adapter.ParseProxy(validMapping)
		require.NoError(t, err)
		require.NotNil(t, proxy)
		assert.NoError(t, proxy.Close())

		for _, badVal := range []int{-1, 1001} {
			badMapping := map[string]any{
				"name":       "xwall-xdrop-rate-limit-bad",
				"type":       "xwall",
				"transport":  "xdrop",
				"psk":        xwallTestPSK,
				"public-key": xwallTestPBK,
				"xdrop": map[string]any{
					"backend":       "s3",
					"endpoint":      "https://storage.yandexcloud.net",
					"region":        "ru-central1",
					"bucket":        "example-bucket",
					"access-key":    "YOUR_ACCESS_KEY",
					"secret-key":    "YOUR_SECRET_KEY",
					"max-rate-mbps": badVal,
				},
			}
			p, perr := adapter.ParseProxy(badMapping)
			assert.Error(t, perr)
			assert.Nil(t, p)
		}
	})
}

func TestXwallDrainAndCloseIdleImmediate(t *testing.T) {
	proxy, err := adapter.ParseProxy(xwallBaseMapping())
	require.NoError(t, err)
	require.NotNil(t, proxy)

	drainer, ok := proxy.Adapter().(interface{ DrainAndClose(context.Context) error })
	require.True(t, ok, "autoCloseProxyAdapter wrapping Xwall must expose DrainAndClose")

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	require.NoError(t, drainer.DrainAndClose(ctx))
	assert.Less(t, time.Since(start), 200*time.Millisecond, "idle DrainAndClose must complete immediately")

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer dialCancel()
	_, dialErr := proxy.DialContext(dialCtx, &C.Metadata{Host: "example.com", DstPort: 443})
	assert.ErrorIs(t, dialErr, xwallclient.ErrClientClosed)
}

func xwallXMineBaseMapping() map[string]any {
	return map[string]any{
		"name":       "test-xmine",
		"type":       "xwall",
		"transport":  "xmine",
		"server":     "play.example.com",
		"port":       25565,
		"psk":        xwallTestPSK,
		"public-key": xwallTestPBK,
	}
}

func TestParseProxyXwallXMine(t *testing.T) {
	t.Run("minimal defaults", func(t *testing.T) {
		proxy, err := adapter.ParseProxy(xwallXMineBaseMapping())
		require.NoError(t, err)
		require.NotNil(t, proxy)
		assert.Equal(t, C.Xwall, proxy.Type())
		assert.Equal(t, "test-xmine", proxy.Name())
		assert.Equal(t, "play.example.com:25565", proxy.Addr())
		assert.False(t, strings.HasPrefix(proxy.Addr(), "xdrop:"), "xmine Addr() must not trigger xdrop: 45s timeout")
		assert.True(t, proxy.SupportUDP())
		assert.NoError(t, proxy.Close())
	})

	t.Run("full options", func(t *testing.T) {
		mapping := xwallXMineBaseMapping()
		mapping["pool-size"] = 2
		mapping["cipher"] = "chacha20-poly1305"
		mapping["idle-pool-timeout"] = "60s"
		mapping["xmine"] = map[string]any{
			"protocol-version": 778,
			"server-address":   "mc.example.org",
			"username":         "Steve_99",
			"max-upload-mbps":  4.5,
		}
		proxy, err := adapter.ParseProxy(mapping)
		require.NoError(t, err)
		require.NotNil(t, proxy)
		assert.Equal(t, C.Xwall, proxy.Type())
		assert.Equal(t, "play.example.com:25565", proxy.Addr())
		assert.NoError(t, proxy.Close())
	})

	t.Run("ip literals without sni", func(t *testing.T) {
		for _, tc := range []struct {
			server string
			want   string
		}{
			{"198.51.100.10", "198.51.100.10:25565"},
			{"2001:db8::1", "[2001:db8::1]:25565"},
		} {
			mapping := xwallXMineBaseMapping()
			mapping["server"] = tc.server
			proxy, err := adapter.ParseProxy(mapping)
			require.NoError(t, err, tc.server)
			assert.Equal(t, tc.want, proxy.Addr())
			assert.NoError(t, proxy.Close())
		}
	})

	t.Run("default port 25565 when omitted or zero", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			server string
			port   any // nil = omit
			want   string
		}{
			{"domain omitted", "play.example.com", nil, "play.example.com:25565"},
			{"domain zero", "play.example.com", 0, "play.example.com:25565"},
			{"ipv4 zero", "198.51.100.10", 0, "198.51.100.10:25565"},
			{"ipv6 omitted", "2001:db8::1", nil, "[2001:db8::1]:25565"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mapping := xwallXMineBaseMapping()
				mapping["server"] = tc.server
				if tc.port == nil {
					delete(mapping, "port")
				} else {
					mapping["port"] = tc.port
				}
				proxy, err := adapter.ParseProxy(mapping)
				require.NoError(t, err)
				assert.Equal(t, tc.want, proxy.Addr())
				assert.NoError(t, proxy.Close())
			})
		}
	})

	t.Run("invalid xmine configs", func(t *testing.T) {
		badCases := []struct {
			name   string
			mutate func(map[string]any)
		}{
			{"missing server", func(m map[string]any) { delete(m, "server") }},
			{"negative port", func(m map[string]any) { m["port"] = -1 }},
			{"port out of range", func(m map[string]any) { m["port"] = 65536 }},
			{"negative idle-pool-timeout", func(m map[string]any) { m["idle-pool-timeout"] = "-1s" }},
			{"forbid path", func(m map[string]any) { m["path"] = "/secret" }},
			{"forbid split-path", func(m map[string]any) { m["split-path"] = "/post" }},
			{"forbid sni", func(m map[string]any) { m["sni"] = "example.com" }},
			{"forbid client-fingerprint", func(m map[string]any) { m["client-fingerprint"] = "chrome" }},
			{"forbid h2-mode", func(m map[string]any) { m["h2-mode"] = "stream" }},
			{"forbid h2-streams", func(m map[string]any) { m["h2-streams"] = 2 }},
			{"forbid downlink-addr", func(m map[string]any) { m["downlink-addr"] = "dl.example.com:443" }},
			{"forbid tls-cert-sha256", func(m map[string]any) { m["tls-cert-sha256"] = xwallTestPinUp }},
			{"forbid xdrop block", func(m map[string]any) { m["xdrop"] = map[string]any{"backend": "s3"} }},
			{"protocol-version too low", func(m map[string]any) { m["xmine"] = map[string]any{"protocol-version": 765} }},
			{"protocol-version too high", func(m map[string]any) { m["xmine"] = map[string]any{"protocol-version": 100001} }},
			{"username too short", func(m map[string]any) { m["xmine"] = map[string]any{"username": "ab"} }},
			{"username too long", func(m map[string]any) { m["xmine"] = map[string]any{"username": "abcdefghijklmnopq"} }},
			{"username invalid char", func(m map[string]any) { m["xmine"] = map[string]any{"username": "Steve-1"} }},
			{"server-address with slash", func(m map[string]any) { m["xmine"] = map[string]any{"server-address": "mc.example.org/bad"} }},
			{"max-upload-mbps too low", func(m map[string]any) { m["xmine"] = map[string]any{"max-upload-mbps": 0.1} }},
			{"max-upload-mbps negative", func(m map[string]any) { m["xmine"] = map[string]any{"max-upload-mbps": -2.0} }},
			{"max-upload-mbps too high", func(m map[string]any) { m["xmine"] = map[string]any{"max-upload-mbps": 1001.0} }},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				m := xwallXMineBaseMapping()
				tc.mutate(m)
				p, err := adapter.ParseProxy(m)
				assert.Error(t, err)
				assert.Nil(t, p)
			})
		}

		t.Run("xmine block without transport xmine", func(t *testing.T) {
			m := xwallBaseMapping()
			m["xmine"] = map[string]any{"protocol-version": 777}
			p, err := adapter.ParseProxy(m)
			assert.Error(t, err)
			assert.Nil(t, p)
		})
	})
}

func startLocalXMineServer(t *testing.T) (host string, port int, pubB64, pskB64 string) {
	t.Helper()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	psk := make([]byte, 32)
	_, err = rand.Read(psk)
	require.NoError(t, err)

	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	pubB64 = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	pskB64 = base64.RawURLEncoding.EncodeToString(psk)

	tmpDir := t.TempDir()
	binName := "xwall-srv"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmpDir, binName)

	buildCmd := exec.Command("go", "build", "-o", binPath, "github.com/redwall-core/xwall/v2/cmd/xwall")
	buildOut, err := buildCmd.CombinedOutput()
	require.NoError(t, err, "go build xwall server: %s", string(buildOut))

	// Reserve an ephemeral loopback TCP port.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listenAddr := probeLn.Addr().String()
	require.NoError(t, probeLn.Close())

	h, pStr, err := net.SplitHostPort(listenAddr)
	require.NoError(t, err)
	port, err = strconv.Atoi(pStr)
	require.NoError(t, err)

	cfgBytes, err := json.Marshal(map[string]any{
		"listen":                listenAddr,
		"transport":             "xmine",
		"private_key":           privB64,
		"psk":                   pskB64,
		"allow_private_targets": true,
		"xmine": map[string]any{
			"protocol_version": 777,
		},
	})
	require.NoError(t, err)
	cfgPath := filepath.Join(tmpDir, "server.json")
	require.NoError(t, os.WriteFile(cfgPath, cfgBytes, 0o600))

	srvCtx, srvCancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(srvCtx, binPath, "server", "-c", cfgPath)
	require.NoError(t, cmd.Start())

	t.Cleanup(func() {
		srvCancel()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, derr := net.DialTimeout("tcp", listenAddr, 100*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			return h, port, pubB64, pskB64
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("local xmine server failed to start listening on %s", listenAddr)
	return "", 0, "", ""
}

func TestXwallXMineE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping xmine E2E test in short mode")
	}

	srvHost, srvPort, pubB64, pskB64 := startLocalXMineServer(t)

	// Start local TCP echo server.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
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
	tcpEchoAddr := tcpLn.Addr().(*net.TCPAddr)

	// Start local UDP echo server.
	udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	t.Cleanup(func() { _ = udpLn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, rerr := udpLn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = udpLn.WriteToUDP(buf[:n], raddr)
		}
	}()
	udpEchoAddr := udpLn.LocalAddr().(*net.UDPAddr)

	proxy, err := adapter.ParseProxy(map[string]any{
		"name":       "e2e-xmine",
		"type":       "xwall",
		"transport":  "xmine",
		"server":     srvHost,
		"port":       srvPort,
		"psk":        pskB64,
		"public-key": pubB64,
		"xmine": map[string]any{
			"protocol-version": 777,
			"server-address":   "play.example.com",
			"username":         "TestUser_1",
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = proxy.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. TCP E2E echo.
	tcpConn, err := proxy.DialContext(ctx, &C.Metadata{
		Host:    "127.0.0.1",
		DstPort: uint16(tcpEchoAddr.Port),
		NetWork: C.TCP,
	})
	require.NoError(t, err)
	msg := []byte("hello-xmine-tcp-e2e")
	_, err = tcpConn.Write(msg)
	require.NoError(t, err)
	got := make([]byte, len(msg))
	_, err = io.ReadFull(tcpConn, got)
	require.NoError(t, err)
	assert.Equal(t, msg, got)

	// 2. UDP E2E echo.
	pc, err := proxy.ListenPacketContext(ctx, &C.Metadata{
		Host:    "127.0.0.1",
		DstPort: uint16(udpEchoAddr.Port),
		NetWork: C.UDP,
	})
	require.NoError(t, err)
	udpMsg := []byte("hello-xmine-udp-e2e")
	_, err = pc.WriteTo(udpMsg, udpEchoAddr)
	require.NoError(t, err)
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(5*time.Second)))
	udpBuf := make([]byte, 256)
	n, _, err := pc.ReadFrom(udpBuf)
	require.NoError(t, err)
	assert.Equal(t, udpMsg, udpBuf[:n])
	require.NoError(t, pc.Close())

	// 3. DrainAndClose waits for active tcpConn, then closes immediately.
	drainer, ok := proxy.Adapter().(interface{ DrainAndClose(context.Context) error })
	require.True(t, ok)

	drainDone := make(chan error, 1)
	go func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer dcancel()
		drainDone <- drainer.DrainAndClose(dctx)
	}()

	select {
	case err := <-drainDone:
		t.Fatalf("DrainAndClose finished prematurely while TCP stream was active: %v", err)
	case <-time.After(80 * time.Millisecond):
	}

	require.NoError(t, tcpConn.Close())
	select {
	case err := <-drainDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("DrainAndClose did not finish after active TCP stream closed")
	}

	_, err = proxy.DialContext(ctx, &C.Metadata{Host: "127.0.0.1", DstPort: uint16(tcpEchoAddr.Port), NetWork: C.TCP})
	assert.ErrorIs(t, err, xwallclient.ErrClientClosed)

	// 4. Wrong PSK is rejected cleanly by the covert pre-auth gate without leaking active refs.
	wrongPSK := make([]byte, 32)
	_, err = rand.Read(wrongPSK)
	require.NoError(t, err)
	badProxy, err := adapter.ParseProxy(map[string]any{
		"name":       "e2e-xmine-bad-auth",
		"type":       "xwall",
		"transport":  "xmine",
		"server":     srvHost,
		"port":       srvPort,
		"psk":        base64.RawURLEncoding.EncodeToString(wrongPSK),
		"public-key": pubB64,
	})
	require.NoError(t, err)

	authCtx, authCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer authCancel()
	badConn, authErr := badProxy.DialContext(authCtx, &C.Metadata{Host: "127.0.0.1", DstPort: uint16(tcpEchoAddr.Port), NetWork: C.TCP})
	require.Error(t, authErr)
	assert.Nil(t, badConn)

	badDrainer, ok := badProxy.Adapter().(interface{ DrainAndClose(context.Context) error })
	require.True(t, ok)
	closeStart := time.Now()
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer closeCancel()
	require.NoError(t, badDrainer.DrainAndClose(closeCtx))
	assert.Less(t, time.Since(closeStart), 500*time.Millisecond, "DrainAndClose after failed dial must complete immediately")
}
