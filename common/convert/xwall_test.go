package convert_test

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	. "github.com/metacubex/mihomo/common/convert"
	"github.com/metacubex/mihomo/log"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	xwallTestPSK   = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	xwallTestPBK   = "JAeaYRmFb4T28IQIIr8kvRwxfpWJr0-LURKgJqtH-wM"
	xwallTestPinUp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	xwallTestPinDL = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func TestConvertsV2RayXwallIPv4(t *testing.T) {
	uri := "xwall://" + xwallTestPSK + "@1.2.3.4:443?pbk=" + xwallTestPBK + "&sni=edge.example.com&path=%2Fv2%2Ftun#node1"

	proxies, err := ConvertsV2Ray([]byte(uri))
	require.NoError(t, err)
	require.Len(t, proxies, 1)

	expected := map[string]any{
		"name":       "node1",
		"type":       "xwall",
		"server":     "1.2.3.4",
		"port":       "443",
		"psk":        xwallTestPSK,
		"public-key": xwallTestPBK,
		"sni":        "edge.example.com",
		"path":       "/v2/tun",
		"udp":        true,
	}
	assert.Equal(t, expected, proxies[0])

	proxy, err := adapter.ParseProxy(proxies[0])
	require.NoError(t, err)
	assert.NoError(t, proxy.Close())
}

func TestConvertsV2RayXwallIPv6(t *testing.T) {
	uri := "xwall://" + xwallTestPSK + "@[2001:db8::1]:8443?pbk=" + xwallTestPBK + "&sni=edge.example.com&path=%2Ftun#v6node"

	proxies, err := ConvertsV2Ray([]byte(uri))
	require.NoError(t, err)
	require.Len(t, proxies, 1)
	assert.Equal(t, "2001:db8::1", proxies[0]["server"])
	assert.Equal(t, "8443", proxies[0]["port"])

	proxy, err := adapter.ParseProxy(proxies[0])
	require.NoError(t, err)
	assert.Equal(t, "[2001:db8::1]:8443", proxy.Addr())
	assert.NoError(t, proxy.Close())
}

func TestConvertsV2RayXwallFullParams(t *testing.T) {
	uri := "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK +
		"&path=%2Fv2%2Fsecret&split_path=%2Fv2%2Fpost&mode=split&fp=firefox&h2_streams=3&cipher=aes-256-gcm" +
		"&pool=5&idle=60s&dl=dl.example.com:8443&dl_sni=dl-edge.example.com&pcs=" + xwallTestPinUp +
		"&dl_pcs=" + xwallTestPinDL + "&sni=www.example.com#full"

	proxies, err := ConvertsV2Ray([]byte(uri))
	require.NoError(t, err)
	require.Len(t, proxies, 1)

	p := proxies[0]
	assert.Equal(t, "full", p["name"])
	assert.Equal(t, "/v2/secret", p["path"])
	assert.Equal(t, "/v2/post", p["split-path"])
	assert.Equal(t, "split", p["h2-mode"])
	assert.Equal(t, "firefox", p["client-fingerprint"])
	assert.Equal(t, 3, p["h2-streams"])
	assert.Equal(t, "aes-256-gcm", p["cipher"])
	assert.Equal(t, 5, p["pool-size"])
	assert.Equal(t, "60s", p["idle-pool-timeout"])
	assert.Equal(t, "dl.example.com:8443", p["downlink-addr"])
	assert.Equal(t, "dl-edge.example.com", p["downlink-sni"])
	assert.Equal(t, xwallTestPinUp, p["tls-cert-sha256"])
	assert.Equal(t, xwallTestPinDL, p["downlink-tls-cert-sha256"])
	assert.Equal(t, "www.example.com", p["sni"])

	proxy, err := adapter.ParseProxy(p)
	require.NoError(t, err)
	assert.NoError(t, proxy.Close())
}

func TestConvertsV2RayXwallPacketUp(t *testing.T) {
	uri := "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK +
		"&path=%2Fv2%2Fsecret&split_path=%2Fv2%2Fpost&mode=packet-up&fp=chrome" +
		"&dl=dl.example.com:8443&dl_sni=dl-edge.example.com&pcs=" + xwallTestPinUp +
		"&dl_pcs=" + xwallTestPinDL + "#pktup"

	proxies, err := ConvertsV2Ray([]byte(uri))
	require.NoError(t, err)
	require.Len(t, proxies, 1)

	p := proxies[0]
	assert.Equal(t, "pktup", p["name"])
	assert.Equal(t, "packet-up", p["h2-mode"])
	assert.Equal(t, "/v2/post", p["split-path"])
	assert.Equal(t, "dl.example.com:8443", p["downlink-addr"])
	assert.Equal(t, "dl-edge.example.com", p["downlink-sni"])
	assert.Equal(t, xwallTestPinUp, p["tls-cert-sha256"])
	assert.Equal(t, xwallTestPinDL, p["downlink-tls-cert-sha256"])

	proxy, err := adapter.ParseProxy(p)
	require.NoError(t, err)
	assert.NoError(t, proxy.Close())
}

func TestConvertsV2RayXwallRejectsLegacySplitAndNonCanonicalParams(t *testing.T) {
	validLine := "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun#ok"

	rejected := map[string]string{
		"legacy split=1":           "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&split=1",
		"legacy split=0":           "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&split=0",
		"legacy split=true":        "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&split=true",
		"legacy split=false":       "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&split=false",
		"uppercase mode":           "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=SPLIT",
		"uppercase packet-up mode": "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=PACKET-UP",
		"spaced mode":              "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=%20split%20",
		"spaced packet-up mode":    "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=%20packet-up%20",
		"uppercase fp":             "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&fp=FIREFOX",
		"spaced fp":                "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&fp=%20firefox%20",
		"spaced idle":              "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&idle=%2060s%20",
		"spaced sni":               "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&sni=%20edge.example.com%20",
		"spaced pcs":               "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&pcs=%20" + xwallTestPinUp + "%20",
		"short pcs":                "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&pcs=abcdef",
		"non-hex pcs":              "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&pcs=gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
		"dl_sni without dl":        "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=split&dl_sni=dl.example.com",
		"dl_pcs without dl":        "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=split&dl_pcs=" + xwallTestPinDL,
		"uppercase dl_sni":         "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=split&dl=dl.example.com:8443&dl_sni=DL.example.com",
		"spaced dl_sni":            "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=split&dl=dl.example.com:8443&dl_sni=%20dl.example.com%20",
		"spaced dl_pcs":            "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=split&dl=dl.example.com:8443&dl_pcs=%20" + xwallTestPinDL + "%20",
		"invalid dl_pcs":           "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=split&dl=dl.example.com:8443&dl_pcs=1234",
	}
	for name, line := range rejected {
		t.Run(name, func(t *testing.T) {
			proxies, err := ConvertsV2Ray([]byte(line + "\n" + validLine))
			require.NoError(t, err)
			require.Len(t, proxies, 1)
			assert.Equal(t, "ok", proxies[0]["name"])
		})
	}
}

func TestConvertsV2RayXwallDefaultName(t *testing.T) {
	uri := "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun"

	proxies, err := ConvertsV2Ray([]byte(uri))
	require.NoError(t, err)
	require.Len(t, proxies, 1)
	assert.Equal(t, "example.com:443", proxies[0]["name"])
}

func TestConvertsV2RayXwallUnicodeFragment(t *testing.T) {
	// "Привет ✈ node" percent-encoded
	uri := "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun" +
		"#%D0%9F%D1%80%D0%B8%D0%B2%D0%B5%D1%82%20%E2%9C%88%20node"

	proxies, err := ConvertsV2Ray([]byte(uri))
	require.NoError(t, err)
	require.Len(t, proxies, 1)
	assert.Equal(t, "Привет ✈ node", proxies[0]["name"])
}

func TestConvertsV2RayXwallUniqueNames(t *testing.T) {
	line := "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun#dup"
	proxies, err := ConvertsV2Ray([]byte(line + "\n" + line))
	require.NoError(t, err)
	require.Len(t, proxies, 2)
	assert.Equal(t, "dup", proxies[0]["name"])
	assert.Equal(t, "dup-01", proxies[1]["name"])
}

func TestConvertsV2RayXwallRejectsMalformedRawQuery(t *testing.T) {
	for _, rawQuery := range []string{
		"pbk=" + xwallTestPBK + "&path=%2Ftun&mode=%zz",
		"pbk=" + xwallTestPBK + "&path=%2Ftun&mode=split;dl=dl.example.com:443",
	} {
		line := "xwall://" + xwallTestPSK + "@example.com:443?" + rawQuery
		proxies, err := ConvertsV2Ray([]byte(line))
		assert.Error(t, err, rawQuery)
		assert.Empty(t, proxies, rawQuery)
	}
}

func TestConvertsV2RayXwallClientValidationParity(t *testing.T) {
	zero32 := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	validLine := "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun#ok"

	invalidLines := map[string]string{
		"low-entropy psk":       "xwall://" + zero32 + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun",
		"uppercase sni":         "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&sni=Edge.example.com",
		"underscore sni":        "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&sni=bad_host.example.com",
		"ip literal sni":        "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&sni=1.2.3.4",
		"downlink missing port": "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=split&dl=dl.example.com",
		"downlink zero port":    "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=split&dl=dl.example.com:0",
		"downlink large port":   "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=split&dl=dl.example.com:65536",
		"downlink invalid port": "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=split&dl=dl.example.com:abc",
		"zoned ipv6 no sni":     "xwall://" + xwallTestPSK + "@[fe80::1%25eth0]:443?pbk=" + xwallTestPBK + "&path=%2Ftun",
		"low-order pbk":         "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + zero32 + "&path=%2Ftun",
	}
	for name, line := range invalidLines {
		t.Run(name, func(t *testing.T) {
			proxies, err := ConvertsV2Ray([]byte(line + "\n" + validLine))
			require.NoError(t, err)
			require.Len(t, proxies, 1)
			assert.Equal(t, "ok", proxies[0]["name"])
		})
	}
}

func TestConvertsV2RayXwallZonedIPv6WithSNI(t *testing.T) {
	uri := "xwall://" + xwallTestPSK + "@[fe80::1%25eth0]:443?pbk=" + xwallTestPBK + "&sni=edge.example.com&path=%2Ftun#zoned"

	proxies, err := ConvertsV2Ray([]byte(uri))
	require.NoError(t, err)
	require.Len(t, proxies, 1)
	assert.Equal(t, "fe80::1%eth0", proxies[0]["server"])
	assert.Equal(t, "edge.example.com", proxies[0]["sni"])

	proxy, err := adapter.ParseProxy(proxies[0])
	require.NoError(t, err)
	assert.NoError(t, proxy.Close())
}

func TestConvertsV2RayXwallInvalidNoPanic(t *testing.T) {
	validLine := "xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun#ok"

	invalidLines := []string{
		"xwall://@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun",                                          // missing psk
		"xwall://" + xwallTestPSK + "@example.com:443?path=%2Ftun",                                               // missing pbk
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK,                                       // missing path
		"xwall://" + xwallTestPSK + "@1.2.3.4:443?pbk=" + xwallTestPBK + "&path=%2Ftun",                          // IP literal missing sni
		"xwall://" + xwallTestPSK + "@example.com?pbk=" + xwallTestPBK + "&path=%2Ftun",                          // missing port
		"xwall://" + xwallTestPSK + "@example.com:0?pbk=" + xwallTestPBK + "&path=%2Ftun",                        // zero port
		"xwall://" + xwallTestPSK + "@example.com:65536?pbk=" + xwallTestPBK + "&path=%2Ftun",                    // port out of range
		"xwall://" + xwallTestPSK + "@example.com:abc?pbk=" + xwallTestPBK + "&path=%2Ftun",                      // non-numeric port
		"xwall//" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun",                       // malformed scheme separator
		"xwall://" + xwallTestPSK + ":pass@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun",                 // unexpected password
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&pool=0",               // pool too small
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&pool=17",              // pool too large
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&pool=x",               // pool not a number
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&split=2",              // invalid split
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=quic",            // invalid mode
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=stream&split=1",  // conflict mode/split
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&fp=edge",              // invalid fp
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&h2_streams=5",         // invalid h2_streams
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&cipher=rc4",           // invalid cipher
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&idle=bad",             // invalid idle
		"xwall://not-base64!!@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun",                              // malformed psk
		"xwall://il-biE6L-33kFOfQb9keGw@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun",                    // legacy 16-byte psk
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=not-base64!!&path=%2Ftun",                              // malformed pbk
		"xwall://" + xwallTestPSK + "@:443?pbk=" + xwallTestPBK + "&path=%2Ftun",                                 // missing host
		"xwall://" + xwallTestPSK + "@:example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun",                     // malformed leading colon authority
		"xwall://" + xwallTestPSK + "@:198.51.100.10:10443?pbk=" + xwallTestPBK + "&sni=example.com&path=%2Ftun", // malformed leading colon IP authority
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&sni=a&sni=b",          // duplicate query key
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&split_path=%2Fb",      // split_path without split mode
		"xwall://" + xwallTestPSK + "=@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun",                     // padded base64url psk
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "=&path=%2Ftun",                     // padded base64url pbk
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2Ftun&unknown=1",            // unknown query param
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2F..%2Ftun",                 // invalid path traversal
		"xwall://" + xwallTestPSK + "@example.com:443?pbk=" + xwallTestPBK + "&path=%2F%2Ftun",                   // double slash in path
	}

	for _, line := range invalidLines {
		proxies, err := ConvertsV2Ray([]byte(line + "\n" + validLine))
		require.NoError(t, err, line)
		require.Len(t, proxies, 1, line)
		assert.Equal(t, "ok", proxies[0]["name"], line)
	}

	// a batch consisting solely of invalid lines must not panic and must
	// yield the usual format error
	_, err := ConvertsV2Ray([]byte(invalidLines[0] + "\n" + invalidLines[1]))
	assert.Error(t, err)
}

func TestConvertsV2RayXwallFragmentValidationAndRedactedWarnings(t *testing.T) {
	sub := log.Subscribe()
	defer log.UnSubscribe(sub)

	host := "secret-edge.example.com"
	lines := []string{
		"xwall://" + xwallTestPSK + "@" + host + ":443?pbk=" + xwallTestPBK + "&path=%2Ftun&mode=stream#sub-stream",
		"xwall://" + xwallTestPSK + "@" + host + ":443?pbk=" + xwallTestPBK + "&path=%2Ftun&split_path=%2Fup&mode=split#sub-split",
		"xwall://" + xwallTestPSK + "@" + host + ":443?pbk=" + xwallTestPBK + "&path=%2Ftun&split_path=%2Fup&mode=packet-up#Сервер%20Москва%20🚀",
		// 7 hostile lines:
		"xwall://" + xwallTestPSK + "@" + host + ":443?pbk=" + xwallTestPBK + "&path=%2Ftun#bad%0d%0ainjected",
		"xwall://" + xwallTestPSK + "@" + host + ":443?pbk=" + xwallTestPBK + "&path=%2Ftun#bad%00nul",
		"xwall://" + xwallTestPSK + "@" + host + ":443?pbk=" + xwallTestPBK + "&path=%2Ftun#bad%1b%5b31m",
		"xwall://" + xwallTestPSK + "@" + host + ":443?pbk=" + xwallTestPBK + "&path=%2Ftun#bad%c2%85ctrl",
		"xwall://" + xwallTestPSK + "@" + host + ":443?pbk=" + xwallTestPBK + "&path=%2Ftun#" + strings.Repeat("a", 129),
		"xwall://shortpsk@" + host + ":443?pbk=" + xwallTestPBK + "&path=%2Ftun#bad-psk",
		"xwall://" + xwallTestPSK + "@" + host + ":443?pbk=" + xwallTestPBK + "&path=%2Ftun&split_path=%2Fup&mode=stream#bad-split-stream",
	}

	proxies, err := ConvertsV2Ray([]byte(strings.Join(lines, "\n")))
	require.NoError(t, err)
	require.Len(t, proxies, 3)
	assert.Equal(t, "sub-stream", proxies[0]["name"])
	assert.Equal(t, "sub-split", proxies[1]["name"])
	assert.Equal(t, "Сервер Москва 🚀", proxies[2]["name"])

	var warnPayload string
	deadline := time.After(2 * time.Second)
	for warnPayload == "" {
		select {
		case ev := <-sub:
			if ev.LogLevel == log.WARNING && strings.Contains(ev.Payload, "xwall subscription: rejected") {
				warnPayload = ev.Payload
			}
		case <-deadline:
			t.Fatal("timed out waiting for redacted xwall subscription warning")
		}
	}

	assert.Contains(t, warnPayload, "rejected 7/10 entries")
	assert.Contains(t, warnPayload, "line 4: control character in fragment")
	assert.Contains(t, warnPayload, "line 5: control character in fragment")
	assert.Contains(t, warnPayload, "line 6: control character in fragment")
	assert.Contains(t, warnPayload, "line 7: control character in fragment")
	assert.Contains(t, warnPayload, "line 8: fragment exceeds 128 characters")
	assert.Contains(t, warnPayload, "line 9: invalid PSK")
	assert.Contains(t, warnPayload, "line 10: split_path not allowed for stream")

	// Strictly redacted: must NEVER leak URI, PSK, PBK, or host.
	assert.NotContains(t, warnPayload, xwallTestPSK)
	assert.NotContains(t, warnPayload, xwallTestPBK)
	assert.NotContains(t, warnPayload, host)
	assert.NotContains(t, warnPayload, "xwall://")
}

func TestConvertsV2RayXwallXMine(t *testing.T) {
	t.Run("minimal domain and ip literals", func(t *testing.T) {
		cases := []struct {
			name       string
			uri        string
			wantServer string
			wantPort   string
			wantName   string
		}{
			{
				name:       "domain",
				uri:        "xwall://" + xwallTestPSK + "@play.example.com:25565?mode=xmine&pbk=" + xwallTestPBK + "#MC-Domain",
				wantServer: "play.example.com",
				wantPort:   "25565",
				wantName:   "MC-Domain",
			},
			{
				name:       "ipv4 without sni",
				uri:        "xwall://" + xwallTestPSK + "@198.51.100.10:25565?mode=xmine&pbk=" + xwallTestPBK + "#MC-IPv4",
				wantServer: "198.51.100.10",
				wantPort:   "25565",
				wantName:   "MC-IPv4",
			},
			{
				name:       "ipv6 without sni",
				uri:        "xwall://" + xwallTestPSK + "@[2001:db8::1]:25565?mode=xmine&pbk=" + xwallTestPBK + "#MC-IPv6",
				wantServer: "2001:db8::1",
				wantPort:   "25565",
				wantName:   "MC-IPv6",
			},
			{
				name:       "bare domain defaults to 25565",
				uri:        "xwall://" + xwallTestPSK + "@play.example.com?mode=xmine&pbk=" + xwallTestPBK + "#MC-Bare-Domain",
				wantServer: "play.example.com",
				wantPort:   "25565",
				wantName:   "MC-Bare-Domain",
			},
			{
				name:       "bare ipv4 defaults to 25565",
				uri:        "xwall://" + xwallTestPSK + "@198.51.100.10?mode=xmine&pbk=" + xwallTestPBK + "#MC-Bare-IPv4",
				wantServer: "198.51.100.10",
				wantPort:   "25565",
				wantName:   "MC-Bare-IPv4",
			},
			{
				name:       "bare ipv6 defaults to 25565",
				uri:        "xwall://" + xwallTestPSK + "@[2001:db8::1]?mode=xmine&pbk=" + xwallTestPBK + "#MC-Bare-IPv6",
				wantServer: "2001:db8::1",
				wantPort:   "25565",
				wantName:   "MC-Bare-IPv6",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				proxies, err := ConvertsV2Ray([]byte(tc.uri))
				require.NoError(t, err)
				require.Len(t, proxies, 1)
				assert.Equal(t, tc.wantName, proxies[0]["name"])
				assert.Equal(t, "xwall", proxies[0]["type"])
				assert.Equal(t, "xmine", proxies[0]["transport"])
				assert.Equal(t, tc.wantServer, proxies[0]["server"])
				assert.Equal(t, tc.wantPort, proxies[0]["port"])
				assert.Equal(t, true, proxies[0]["udp"])
				_, hasH2Mode := proxies[0]["h2-mode"]
				assert.False(t, hasH2Mode)

				proxy, err := adapter.ParseProxy(proxies[0])
				require.NoError(t, err)
				assert.NoError(t, proxy.Close())
			})
		}
	})

	t.Run("full params roundtrip into ParseProxy", func(t *testing.T) {
		uri := "xwall://" + xwallTestPSK + "@play.example.com:25565?mode=xmine&pbk=" + xwallTestPBK +
			"&mc_ver=778&mc_host=mc.example.org&mc_user=Steve_99&ul_mbps=4.5&pool=2&idle=60s&cipher=chacha20-poly1305" +
			"#%D0%9C%D0%B0%D0%B9%D0%BD%20%E2%9B%8F"
		proxies, err := ConvertsV2Ray([]byte(uri))
		require.NoError(t, err)
		require.Len(t, proxies, 1)

		p := proxies[0]
		assert.Equal(t, "Майн ⛏", p["name"])
		assert.Equal(t, "xmine", p["transport"])
		assert.Equal(t, 2, p["pool-size"])
		assert.Equal(t, "60s", p["idle-pool-timeout"])
		assert.Equal(t, "chacha20-poly1305", p["cipher"])
		xm, ok := p["xmine"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, 778, xm["protocol-version"])
		assert.Equal(t, "mc.example.org", xm["server-address"])
		assert.Equal(t, "Steve_99", xm["username"])
		assert.Equal(t, 4.5, xm["max-upload-mbps"])

		proxy, err := adapter.ParseProxy(p)
		require.NoError(t, err)
		assert.Equal(t, "play.example.com:25565", proxy.Addr())
		assert.NoError(t, proxy.Close())
	})
}

func TestConvertsV2RayXwallXMineInvalidAndRedactedWarnings(t *testing.T) {
	sub := log.Subscribe()
	defer log.UnSubscribe(sub)

	host := "secret-mc.example.com"
	base := "xwall://" + xwallTestPSK + "@" + host + ":25565?mode=xmine&pbk=" + xwallTestPBK
	validLine := base + "#ok-xmine"

	badCases := map[string]string{
		"forbid path":          base + "&path=%2Ftun",
		"forbid split_path":    base + "&split_path=%2Fup",
		"forbid sni":           base + "&sni=example.com",
		"forbid fp":            base + "&fp=chrome",
		"forbid h2_streams":    base + "&h2_streams=2",
		"forbid dl":            base + "&dl=dl.example.com:443",
		"forbid pcs":           base + "&pcs=" + xwallTestPinUp,
		"bad mc_ver low":       base + "&mc_ver=765",
		"bad mc_ver nonnum":    base + "&mc_ver=abc",
		"bad mc_user short":    base + "&mc_user=ab",
		"bad mc_user long":     base + "&mc_user=abcdefghijklmnopq",
		"bad mc_user chars":    base + "&mc_user=Steve-1",
		"bad mc_host slash":    base + "&mc_host=mc.example.org%2Fbad",
		"bad ul_mbps low":      base + "&ul_mbps=0.1",
		"bad ul_mbps high":     base + "&ul_mbps=1001",
		"bad ul_mbps neg":      base + "&ul_mbps=-4",
		"bad ul_mbps nan":      base + "&ul_mbps=NaN",
		"bad ul_mbps inf":      base + "&ul_mbps=Inf",
		"bad fragment ctrl":    base + "#Bad%0ANode",
		"bad fragment long":    base + "#" + strings.Repeat("x", 129),
		"mc_ver in h2 mode":    "xwall://" + xwallTestPSK + "@" + host + ":443?pbk=" + xwallTestPBK + "&path=%2Ftun&mc_ver=777",
		"mc_user in h2 mode":   "xwall://" + xwallTestPSK + "@" + host + ":443?pbk=" + xwallTestPBK + "&path=%2Ftun&mc_user=Steve_1",
		"bare host in h2 mode": "xwall://" + xwallTestPSK + "@" + host + "?pbk=" + xwallTestPBK + "&path=%2Ftun",
		"empty port xmine":     "xwall://" + xwallTestPSK + "@" + host + ":?mode=xmine&pbk=" + xwallTestPBK,
		"zero port xmine":      "xwall://" + xwallTestPSK + "@" + host + ":0?mode=xmine&pbk=" + xwallTestPBK,
		"bracketed ipv4 xmine": "xwall://" + xwallTestPSK + "@[198.51.100.10]?mode=xmine&pbk=" + xwallTestPBK,
	}

	for name, badURI := range badCases {
		t.Run(name, func(t *testing.T) {
			proxies, err := ConvertsV2Ray([]byte(badURI + "\n" + validLine))
			require.NoError(t, err)
			require.Len(t, proxies, 1)
			assert.Equal(t, "ok-xmine", proxies[0]["name"])
		})
	}

	// Verify redacted warning for a batch with hostile xmine entries.
	batch := strings.Join([]string{
		validLine,
		base + "&path=%2Fsecret#conflict-path",
		base + "&sni=example.com#conflict-sni",
		base + "&mc_user=bad-user#bad-user",
		base + "#bad%0d%0actrl",
	}, "\n")
	proxies, err := ConvertsV2Ray([]byte(batch))
	require.NoError(t, err)
	require.Len(t, proxies, 1)

	var warnPayload string
	deadline := time.After(2 * time.Second)
	for warnPayload == "" {
		select {
		case ev := <-sub:
			if ev.LogLevel == log.WARNING && strings.Contains(ev.Payload, "rejected 4/5 entries") {
				warnPayload = ev.Payload
			}
		case <-deadline:
			t.Fatal("timed out waiting for redacted xmine subscription warning")
		}
	}
	assert.Contains(t, warnPayload, "line 2: path not allowed for xmine")
	assert.Contains(t, warnPayload, "line 3: sni not allowed for xmine")
	assert.Contains(t, warnPayload, "line 4: invalid mc_user")
	assert.Contains(t, warnPayload, "line 5: control character in fragment")
	assert.NotContains(t, warnPayload, xwallTestPSK)
	assert.NotContains(t, warnPayload, xwallTestPBK)
	assert.NotContains(t, warnPayload, host)
	assert.NotContains(t, warnPayload, "xwall://")
}
