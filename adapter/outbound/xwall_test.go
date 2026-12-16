package outbound_test

import (
	"context"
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
	xwallTestPSK   = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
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
