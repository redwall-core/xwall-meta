package convert_test

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/convert"
	"github.com/metacubex/mihomo/log"
	"github.com/redwall-core/xwall/v2/pkg/xwallclient"
)

func TestXwallURIParserCrossParityMatrix(t *testing.T) {
	const (
		psk   = xwallTestPSK
		pbk   = xwallTestPBK
		pin1  = xwallTestPinUp
		pin2  = xwallTestPinDL
		lowPK = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" // all-zero X25519 low-order key
		weakP = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" // low-entropy PSK
	)

	h2Base := "xwall://" + psk + "@edge.example.com:443?pbk=" + pbk + "&path=%2Fv2%2Ftun"
	xmBase := "xwall://" + psk + "@mc.example.com:25565?mode=xmine&pbk=" + pbk

	rune127 := strings.Repeat("a", 127)
	rune128 := strings.Repeat("a", 128)
	rune129 := strings.Repeat("a", 129)
	multi128 := strings.Repeat("Ж", 128)
	multi129 := strings.Repeat("Ж", 129)
	emoji128 := strings.Repeat("🚀", 128)
	emoji129 := strings.Repeat("🚀", 129)

	type parityCase struct {
		name string
		uri  string
		want bool // true = ACCEPT, false = REJECT
	}

	cases := []parityCase{
		// --- Valid H2 stream / split / packet-up ---
		{"h2_minimal_domain", h2Base, true},
		{"h2_minimal_with_fragment", h2Base + "#node-1", true},
		{"h2_ipv4_with_sni", "xwall://" + psk + "@1.2.3.4:443?pbk=" + pbk + "&sni=edge.example.com&path=%2Fv2%2Ftun", true},
		{"h2_ipv6_with_sni", "xwall://" + psk + "@[2001:db8::1]:8443?pbk=" + pbk + "&sni=edge.example.com&path=%2Ftun", true},
		{"h2_mode_stream", h2Base + "&mode=stream", true},
		{"h2_mode_split", h2Base + "&mode=split&split_path=%2Fv2%2Fpost", true},
		{"h2_mode_split_dl", h2Base + "&mode=split&split_path=%2Fv2%2Fpost&dl=dl.example.com:8443&dl_sni=dl-edge.example.com&dl_pcs=" + pin2, true},
		{"h2_mode_packet_up", h2Base + "&mode=packet-up&split_path=%2Fv2%2Fup", true},
		{"h2_mode_packet_up_dl", h2Base + "&mode=packet-up&dl=dl.example.com:443&dl_sni=dl.example.com", true},
		{"h2_fp_chrome", h2Base + "&fp=chrome", true},
		{"h2_fp_firefox", h2Base + "&fp=firefox", true},
		{"h2_fp_safari", h2Base + "&fp=safari", true},
		{"h2_fp_randomized", h2Base + "&fp=randomized", true},
		{"h2_cipher_aes256", h2Base + "&cipher=aes-256-gcm", true},
		{"h2_cipher_aes128", h2Base + "&cipher=aes-128-gcm", true},
		{"h2_cipher_chacha20", h2Base + "&cipher=chacha20-poly1305", true},
		{"h2_pool_1", h2Base + "&pool=1", true},
		{"h2_pool_16", h2Base + "&pool=16", true},
		{"h2_streams_1", h2Base + "&h2_streams=1", true},
		{"h2_streams_4", h2Base + "&h2_streams=4", true},
		{"h2_idle_0s", h2Base + "&idle=0s", true},
		{"h2_idle_120s", h2Base + "&idle=120s", true},
		{"h2_pcs_valid", h2Base + "&pcs=" + pin1, true},
		{"h2_trailing_slash", "xwall://" + psk + "@edge.example.com:443/?pbk=" + pbk + "&path=%2Ftun", true},
		{"h2_path_tilde_dot_dash", "xwall://" + psk + "@edge.example.com:443?pbk=" + pbk + "&path=%2Fa-b_c.d~e%2F1", true},
		{"h2_port_1", "xwall://" + psk + "@edge.example.com:1?pbk=" + pbk + "&path=%2Ftun", true},
		{"h2_port_65535", "xwall://" + psk + "@edge.example.com:65535?pbk=" + pbk + "&path=%2Ftun", true},

		// --- Valid XMINE ---
		{"xmine_minimal_host_port", xmBase, true},
		{"xmine_bare_domain_default_25565", "xwall://" + psk + "@mc.example.com?mode=xmine&pbk=" + pbk, true},
		{"xmine_bare_ipv4_default_25565", "xwall://" + psk + "@198.51.100.10?mode=xmine&pbk=" + pbk, true},
		{"xmine_bare_ipv6_default_25565", "xwall://" + psk + "@[2001:db8::9]?mode=xmine&pbk=" + pbk, true},
		{"xmine_ipv4_explicit_port", "xwall://" + psk + "@198.51.100.10:25566?mode=xmine&pbk=" + pbk, true},
		{"xmine_ipv6_explicit_port", "xwall://" + psk + "@[2001:db8::9]:25566?mode=xmine&pbk=" + pbk, true},
		{"xmine_mc_ver_min_766", xmBase + "&mc_ver=766", true},
		{"xmine_mc_ver_774", xmBase + "&mc_ver=774", true},
		{"xmine_mc_ver_max_100000", xmBase + "&mc_ver=100000", true},
		{"xmine_mc_host", xmBase + "&mc_host=play.hypixel.net", true},
		{"xmine_mc_user_min3", xmBase + "&mc_user=abc", true},
		{"xmine_mc_user_max16", xmBase + "&mc_user=Player_Name_1234", true},
		{"xmine_ul_mbps_zero", xmBase + "&ul_mbps=0", true},
		{"xmine_ul_mbps_min", xmBase + "&ul_mbps=0.5", true},
		{"xmine_ul_mbps_max", xmBase + "&ul_mbps=1000", true},
		{"xmine_pool_1", xmBase + "&pool=1", true},
		{"xmine_pool_16", xmBase + "&pool=16", true},
		{"xmine_cipher_chacha20", xmBase + "&cipher=chacha20-poly1305", true},
		{"xmine_idle_60s", xmBase + "&idle=60s", true},
		{"xmine_full_valid", xmBase + "&mc_ver=774&mc_host=play.example.org&mc_user=Steve_01&ul_mbps=12.5&pool=2&idle=90s&cipher=aes-128-gcm#XMINE-SE", true},

		// --- Fragment boundary & UTF-8 / control characters ---
		{"frag_127_ascii", h2Base + "#" + rune127, true},
		{"frag_128_ascii", h2Base + "#" + rune128, true},
		{"frag_129_ascii_reject", h2Base + "#" + rune129, false},
		{"frag_128_cyrillic", h2Base + "#" + multi128, true},
		{"frag_129_cyrillic_reject", h2Base + "#" + multi129, false},
		{"frag_128_emoji", h2Base + "#" + emoji128, true},
		{"frag_129_emoji_reject", h2Base + "#" + emoji129, false},
		{"frag_invalid_utf8_ff", h2Base + "#%FF", false},
		{"frag_invalid_utf8_fe_ff", h2Base + "#node%FE%FF", false},
		{"frag_invalid_utf8_overlong", h2Base + "#%C0%AF", false},
		{"frag_xmine_invalid_utf8", xmBase + "#%FF", false},
		{"frag_ctrl_nul", h2Base + "#bad%00name", false},
		{"frag_ctrl_lf", h2Base + "#bad%0Aname", false},
		{"frag_ctrl_cr", h2Base + "#bad%0Dname", false},
		{"frag_ctrl_tab", h2Base + "#bad%09name", false},
		{"frag_ctrl_del", h2Base + "#bad%7Fname", false},
		{"frag_ctrl_c1", h2Base + "#bad%C2%85name", false},
		{"frag_bidi_rlo_u202e", h2Base + "#node%E2%80%AEname", false},
		{"frag_bidi_lri_u2066", h2Base + "#node%E2%81%A6name", false},
		{"frag_xmine_bidi_rlo_u202e", xmBase + "#mc%E2%80%AEname", false},

		// --- Explicit empty mc_ver & numeric bounds (MEDIUM-01) ---
		{"xmine_mc_ver_empty_reject", xmBase + "&mc_ver=", false},
		{"xmine_mc_ver_zero_reject", xmBase + "&mc_ver=0", false},
		{"xmine_mc_ver_765_reject", xmBase + "&mc_ver=765", false},
		{"xmine_mc_ver_100001_reject", xmBase + "&mc_ver=100001", false},
		{"xmine_mc_ver_negative_reject", xmBase + "&mc_ver=-1", false},
		{"xmine_mc_ver_nonint_reject", xmBase + "&mc_ver=abc", false},
		{"xmine_mc_ver_float_reject", xmBase + "&mc_ver=774.5", false},

		// --- XMINE parameter validation ---
		{"xmine_mc_user_too_short", xmBase + "&mc_user=ab", false},
		{"xmine_mc_user_too_long", xmBase + "&mc_user=12345678901234567", false},
		{"xmine_mc_user_bad_char_dash", xmBase + "&mc_user=bad-name", false},
		{"xmine_mc_user_bad_char_space", xmBase + "&mc_user=bad%20name", false},
		{"xmine_mc_host_slash", xmBase + "&mc_host=bad/host", false},
		{"xmine_mc_host_space", xmBase + "&mc_host=bad%20host", false},
		{"xmine_mc_host_bidi_rlo_u202e", xmBase + "&mc_host=play%E2%80%AE.example.com", false},
		{"xmine_mc_host_bidi_lri_u2066", xmBase + "&mc_host=play%E2%81%A6.example.com", false},
		{"xmine_mc_host_too_long", xmBase + "&mc_host=" + strings.Repeat("a", 256), false},
		{"xmine_ul_mbps_too_low", xmBase + "&ul_mbps=0.4", false},
		{"xmine_ul_mbps_too_high", xmBase + "&ul_mbps=1000.1", false},
		{"xmine_ul_mbps_negative", xmBase + "&ul_mbps=-5", false},
		{"xmine_ul_mbps_nan", xmBase + "&ul_mbps=NaN", false},
		{"xmine_ul_mbps_inf", xmBase + "&ul_mbps=Inf", false},
		{"xmine_ul_mbps_nonnum", xmBase + "&ul_mbps=fast", false},

		// --- Cross-transport forbidden parameters ---
		{"xmine_forbids_path", xmBase + "&path=%2Ftun", false},
		{"xmine_forbids_split_path", xmBase + "&split_path=%2Fpost", false},
		{"xmine_forbids_sni", xmBase + "&sni=edge.example.com", false},
		{"xmine_forbids_fp", xmBase + "&fp=chrome", false},
		{"xmine_forbids_h2_streams", xmBase + "&h2_streams=2", false},
		{"xmine_forbids_dl", xmBase + "&dl=dl.example.com:443", false},
		{"xmine_forbids_dl_sni", xmBase + "&dl_sni=dl.example.com", false},
		{"xmine_forbids_pcs", xmBase + "&pcs=" + pin1, false},
		{"xmine_forbids_dl_pcs", xmBase + "&dl_pcs=" + pin2, false},
		{"h2_forbids_mc_ver", h2Base + "&mc_ver=774", false},
		{"h2_forbids_mc_host", h2Base + "&mc_host=play.example.com", false},
		{"h2_forbids_mc_user", h2Base + "&mc_user=Steve", false},
		{"h2_forbids_ul_mbps", h2Base + "&ul_mbps=10", false},

		// --- Host / port / userinfo / path / query / keys hostile vectors ---
		{"missing_psk", "xwall://@edge.example.com:443?pbk=" + pbk + "&path=%2Ftun", false},
		{"unexpected_password", "xwall://" + psk + ":secret@edge.example.com:443?pbk=" + pbk + "&path=%2Ftun", false},
		{"low_entropy_psk", "xwall://" + weakP + "@edge.example.com:443?pbk=" + pbk + "&path=%2Ftun", false},
		{"short_psk", "xwall://AAAA@edge.example.com:443?pbk=" + pbk + "&path=%2Ftun", false},
		{"padded_psk", "xwall://" + psk + "=@edge.example.com:443?pbk=" + pbk + "&path=%2Ftun", false},
		{"missing_pbk", "xwall://" + psk + "@edge.example.com:443?path=%2Ftun", false},
		{"low_order_pbk", "xwall://" + psk + "@edge.example.com:443?pbk=" + lowPK + "&path=%2Ftun", false},
		{"short_pbk", "xwall://" + psk + "@edge.example.com:443?pbk=AAAA&path=%2Ftun", false},
		{"h2_missing_port", "xwall://" + psk + "@edge.example.com?pbk=" + pbk + "&path=%2Ftun", false},
		{"h2_port_0", "xwall://" + psk + "@edge.example.com:0?pbk=" + pbk + "&path=%2Ftun", false},
		{"h2_port_65536", "xwall://" + psk + "@edge.example.com:65536?pbk=" + pbk + "&path=%2Ftun", false},
		{"xmine_port_0", "xwall://" + psk + "@mc.example.com:0?mode=xmine&pbk=" + pbk, false},
		{"xmine_port_65536", "xwall://" + psk + "@mc.example.com:65536?mode=xmine&pbk=" + pbk, false},
		{"unexpected_uri_path", "xwall://" + psk + "@edge.example.com:443/extra?pbk=" + pbk + "&path=%2Ftun", false},
		{"h2_missing_path", "xwall://" + psk + "@edge.example.com:443?pbk=" + pbk, false},
		{"h2_root_path_only", "xwall://" + psk + "@edge.example.com:443?pbk=" + pbk + "&path=%2F", false},
		{"h2_path_traversal", "xwall://" + psk + "@edge.example.com:443?pbk=" + pbk + "&path=%2Fa%2F..%2Fb", false},
		{"h2_path_double_slash", "xwall://" + psk + "@edge.example.com:443?pbk=" + pbk + "&path=%2Fa%2F%2Fb", false},
		{"h2_ip_without_sni", "xwall://" + psk + "@1.2.3.4:443?pbk=" + pbk + "&path=%2Ftun", false},
		{"h2_sni_is_ip", h2Base + "&sni=1.2.3.4", false},
		{"h2_sni_leading_dot", h2Base + "&sni=.example.com", false},
		{"h2_invalid_mode", h2Base + "&mode=grpc", false},
		{"h2_split_path_on_stream", h2Base + "&mode=stream&split_path=%2Fpost", false},
		{"h2_dl_on_stream", h2Base + "&mode=stream&dl=dl.example.com:443", false},
		{"h2_dl_sni_without_dl", h2Base + "&mode=split&dl_sni=dl.example.com", false},
		{"h2_dl_pcs_without_dl", h2Base + "&mode=split&dl_pcs=" + pin2, false},
		{"h2_bad_fp", h2Base + "&fp=edge", false},
		{"h2_bad_cipher", h2Base + "&cipher=rc4", false},
		{"h2_pool_0", h2Base + "&pool=0", false},
		{"h2_pool_17", h2Base + "&pool=17", false},
		{"h2_streams_0", h2Base + "&h2_streams=0", false},
		{"h2_streams_5", h2Base + "&h2_streams=5", false},
		{"h2_idle_negative", h2Base + "&idle=-5s", false},
		{"h2_idle_garbage", h2Base + "&idle=notaduration", false},
		{"h2_pcs_short", h2Base + "&pcs=abcd", false},
		{"h2_pcs_whitespace", h2Base + "&pcs=%20" + pin1, false},
		{"unknown_query_param", h2Base + "&unknown=1", false},
		{"legacy_split_param", h2Base + "&split=1", false},
		{"duplicate_pbk", h2Base + "&pbk=" + pbk, false},
		{"duplicate_pool", h2Base + "&pool=1&pool=2", false},
		{"duplicate_mc_ver", xmBase + "&mc_ver=774&mc_ver=775", false},
		{"bad_percent_query", h2Base + "&sni=%ZZ", false},
	}

	if len(cases) < 100 {
		t.Fatalf("parity matrix has %d cases, expected >= 100", len(cases))
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			_, xwallErr := xwallclient.ValidateURI(tc.uri)
			xwallAccept := xwallErr == nil

			proxies, metaErr := convert.ConvertsV2Ray([]byte(tc.uri))
			metaAccept := metaErr == nil && len(proxies) == 1

			if xwallAccept != metaAccept {
				t.Fatalf("PARITY MISMATCH for %q:\n  xwall ParseURI: accept=%v (err=%v)\n  mihomo ConvertsV2Ray: accept=%v (err=%v)",
					tc.name, xwallAccept, xwallErr, metaAccept, metaErr)
			}
			if xwallAccept != tc.want {
				t.Fatalf("UNEXPECTED VERDICT for %q: got accept=%v (xwallErr=%v, metaErr=%v), want %v",
					tc.name, xwallAccept, xwallErr, metaErr, tc.want)
			}
			if metaAccept {
				p, perr := adapter.ParseProxy(proxies[0])
				if perr != nil {
					t.Fatalf("adapter.ParseProxy rejected accepted URI %q: %v", tc.name, perr)
				}
				_ = p.Close()
			}
		})
	}

	// Verify bare host xmine defaults port to 25565 in ConvertsV2Ray.
	t.Run("xmine_bare_host_port_25565", func(t *testing.T) {
		uri := "xwall://" + psk + "@mc.example.com?mode=xmine&pbk=" + pbk + "#bare-mc"
		proxies, err := convert.ConvertsV2Ray([]byte(uri))
		if err != nil || len(proxies) != 1 {
			t.Fatalf("ConvertsV2Ray(bare xmine): proxies=%d err=%v", len(proxies), err)
		}
		if got := proxies[0]["port"]; got != "25565" {
			t.Fatalf("bare xmine port = %v, want 25565", got)
		}
	})

	// Verify rejected subscription warnings are redacted and never leak PSK, PBK, or secret path.
	t.Run("redacted_warnings_no_secret_leak", func(t *testing.T) {
		secretPath := "/super-secret-path-998877"
		validURI := "xwall://" + psk + "@edge.example.com:443?pbk=" + pbk + "&path=" + secretPath + "#good"
		badURI1 := "xwall://" + psk + "@mc.example.com:25565?mode=xmine&pbk=" + pbk + "&mc_ver=#bad-empty-ver"
		badURI2 := "xwall://" + psk + "@edge.example.com:443?pbk=" + pbk + "&path=" + secretPath + "#%FF"
		sub := fmt.Sprintf("%s\n%s\n%s\n", validURI, badURI1, badURI2)

		logCh := log.Subscribe()
		defer log.UnSubscribe(logCh)

		proxies, err := convert.ConvertsV2Ray([]byte(sub))
		if err != nil {
			t.Fatalf("ConvertsV2Ray mixed subscription: %v", err)
		}
		if len(proxies) != 1 {
			t.Fatalf("expected 1 valid proxy, got %d", len(proxies))
		}

		var warnMsg string
		deadline := time.After(500 * time.Millisecond)
		for warnMsg == "" {
			select {
			case ev := <-logCh:
				if ev.LogLevel == log.WARNING && strings.Contains(ev.Payload, "xwall subscription: rejected") {
					warnMsg = ev.Payload
				}
			case <-deadline:
				t.Fatal("timed out waiting for xwall subscription warning log")
			}
		}

		for _, secret := range []string{psk, pbk, secretPath, "super-secret-path"} {
			if strings.Contains(warnMsg, secret) {
				t.Fatalf("redacted warning leaked secret %q: %s", secret, warnMsg)
			}
		}
		if !strings.Contains(warnMsg, "rejected 2/3") {
			t.Fatalf("unexpected warning summary: %s", warnMsg)
		}
	})
}

func TestXwallURIParityIPv6AuthorityCanonicalization(t *testing.T) {
	const (
		psk = xwallTestPSK
		pbk = xwallTestPBK
	)

	cases := []struct {
		name     string
		uri      string
		want     bool
		wantHost string
		wantPort string
	}{
		{
			name: "xmine_unbracketed_ipv6_reject",
			uri:  "xwall://" + psk + "@2001:db8::1?mode=xmine&pbk=" + pbk,
			want: false,
		},
		{
			name: "h2_unbracketed_ipv6_reject",
			uri:  "xwall://" + psk + "@2001:db8::1?pbk=" + pbk + "&sni=edge.example.com&path=%2Ftun",
			want: false,
		},
		{
			name: "xmine_unbracketed_ipv6_with_port_reject",
			uri:  "xwall://" + psk + "@2001:db8::1:25565?mode=xmine&pbk=" + pbk,
			want: false,
		},
		{
			name:     "xmine_bracketed_ipv6_default_port",
			uri:      "xwall://" + psk + "@[2001:db8::1]?mode=xmine&pbk=" + pbk + "#v6-default",
			want:     true,
			wantHost: "2001:db8::1",
			wantPort: "25565",
		},
		{
			name:     "xmine_bracketed_ipv6_explicit_port",
			uri:      "xwall://" + psk + "@[2001:db8::1]:25565?mode=xmine&pbk=" + pbk + "#v6-explicit",
			want:     true,
			wantHost: "2001:db8::1",
			wantPort: "25565",
		},
		{
			name:     "h2_bracketed_ipv6_explicit_port",
			uri:      "xwall://" + psk + "@[2001:db8::1]:443?pbk=" + pbk + "&sni=edge.example.com&path=%2Fv2%2Ftun#v6-h2",
			want:     true,
			wantHost: "2001:db8::1",
			wantPort: "443",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			xwallName, xwallErr := xwallclient.ValidateURI(tc.uri)
			xwallAccept := xwallErr == nil

			proxies, metaErr := convert.ConvertsV2Ray([]byte(tc.uri))
			metaAccept := metaErr == nil && len(proxies) == 1

			if xwallAccept != metaAccept {
				t.Fatalf("IPv6 PARITY MISMATCH for %q: xwall accept=%v (err=%v) vs mihomo accept=%v (err=%v)",
					tc.name, xwallAccept, xwallErr, metaAccept, metaErr)
			}
			if xwallAccept != tc.want {
				t.Fatalf("unexpected verdict for %q: got accept=%v (xwallErr=%v, metaErr=%v), want %v",
					tc.name, xwallAccept, xwallErr, metaErr, tc.want)
			}
			if !tc.want {
				return
			}

			got := proxies[0]
			if got["server"] != tc.wantHost {
				t.Fatalf("server = %v, want %q", got["server"], tc.wantHost)
			}
			if got["port"] != tc.wantPort {
				t.Fatalf("port = %v, want %q", got["port"], tc.wantPort)
			}
			if xwallName != "" && got["name"] != xwallName {
				t.Fatalf("name = %v, want %q", got["name"], xwallName)
			}
			p, err := adapter.ParseProxy(got)
			if err != nil {
				t.Fatalf("adapter.ParseProxy(%q): %v", tc.name, err)
			}
			defer func() { _ = p.Close() }()
			wantAddr := net.JoinHostPort(tc.wantHost, tc.wantPort)
			if p.Addr() != wantAddr {
				t.Fatalf("proxy.Addr() = %q, want %q", p.Addr(), wantAddr)
			}
		})
	}
}

func TestXwallNormalizedConfigParity(t *testing.T) {
	const (
		psk  = xwallTestPSK
		pbk  = xwallTestPBK
		pin1 = xwallTestPinUp
		pin2 = xwallTestPinDL
	)

	t.Run("h2_split_full_fields", func(t *testing.T) {
		uri := "xwall://" + psk + "@edge.example.com:8443?pbk=" + pbk +
			"&path=%2Fv2%2Ftun&mode=split&split_path=%2Fv2%2Fpost" +
			"&sni=cdn.example.com&dl=dl.example.com:9443&dl_sni=dl-cdn.example.com" +
			"&pcs=" + pin1 + "&dl_pcs=" + pin2 +
			"&fp=firefox&cipher=chacha20-poly1305&pool=4&h2_streams=3&idle=90s#H2-Node"

		wantName, err := xwallclient.ValidateURI(uri)
		if err != nil {
			t.Fatalf("xwallclient.ValidateURI: %v", err)
		}
		proxies, err := convert.ConvertsV2Ray([]byte(uri))
		if err != nil || len(proxies) != 1 {
			t.Fatalf("ConvertsV2Ray: proxies=%d err=%v", len(proxies), err)
		}
		got := proxies[0]

		checks := map[string]any{
			"name":                     wantName,
			"type":                     "xwall",
			"server":                   "edge.example.com",
			"port":                     "8443",
			"psk":                      psk,
			"public-key":               pbk,
			"path":                     "/v2/tun",
			"h2-mode":                  "split",
			"split-path":               "/v2/post",
			"sni":                      "cdn.example.com",
			"downlink-addr":            "dl.example.com:9443",
			"downlink-sni":             "dl-cdn.example.com",
			"tls-cert-sha256":          pin1,
			"downlink-tls-cert-sha256": pin2,
			"client-fingerprint":       "firefox",
			"cipher":                   "chacha20-poly1305",
			"pool-size":                4,
			"h2-streams":               3,
			"idle-pool-timeout":        "90s",
			"udp":                      true,
		}
		for k, want := range checks {
			if got[k] != want {
				t.Fatalf("field %q = %#v, want %#v", k, got[k], want)
			}
		}

		p, err := adapter.ParseProxy(got)
		if err != nil {
			t.Fatalf("adapter.ParseProxy: %v", err)
		}
		defer func() { _ = p.Close() }()
		if p.Name() != "H2-Node" || p.Addr() != "edge.example.com:8443" {
			t.Fatalf("parsed proxy name=%q addr=%q, want H2-Node / edge.example.com:8443", p.Name(), p.Addr())
		}
	})

	t.Run("xmine_full_fields_and_default_port", func(t *testing.T) {
		uri := "xwall://" + psk + "@[2001:db8::42]?mode=xmine&pbk=" + pbk +
			"&mc_ver=774&mc_host=play.example.org&mc_user=Player_01&ul_mbps=12.5" +
			"&cipher=aes-128-gcm&pool=2&idle=45s#XMINE-V6"

		wantName, err := xwallclient.ValidateURI(uri)
		if err != nil {
			t.Fatalf("xwallclient.ValidateURI: %v", err)
		}
		proxies, err := convert.ConvertsV2Ray([]byte(uri))
		if err != nil || len(proxies) != 1 {
			t.Fatalf("ConvertsV2Ray: proxies=%d err=%v", len(proxies), err)
		}
		got := proxies[0]

		topChecks := map[string]any{
			"name":              wantName,
			"type":              "xwall",
			"transport":         "xmine",
			"server":            "2001:db8::42",
			"port":              "25565",
			"psk":               psk,
			"public-key":        pbk,
			"cipher":            "aes-128-gcm",
			"pool-size":         2,
			"idle-pool-timeout": "45s",
			"udp":               true,
		}
		for k, want := range topChecks {
			if got[k] != want {
				t.Fatalf("field %q = %#v, want %#v", k, got[k], want)
			}
		}

		xmineMap, ok := got["xmine"].(map[string]any)
		if !ok {
			t.Fatalf("xmine block missing or wrong type: %#v", got["xmine"])
		}
		xmineChecks := map[string]any{
			"protocol-version": 774,
			"server-address":   "play.example.org",
			"username":         "Player_01",
			"max-upload-mbps":  12.5,
		}
		for k, want := range xmineChecks {
			if xmineMap[k] != want {
				t.Fatalf("xmine[%q] = %#v, want %#v", k, xmineMap[k], want)
			}
		}

		p, err := adapter.ParseProxy(got)
		if err != nil {
			t.Fatalf("adapter.ParseProxy: %v", err)
		}
		defer func() { _ = p.Close() }()
		if p.Name() != "XMINE-V6" || p.Addr() != "[2001:db8::42]:25565" {
			t.Fatalf("parsed proxy name=%q addr=%q, want XMINE-V6 / [2001:db8::42]:25565", p.Name(), p.Addr())
		}
	})
}
