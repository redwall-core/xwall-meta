package convert

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/metacubex/mihomo/log"
)

// ConvertsV2Ray convert V2Ray subscribe proxies data to mihomo proxies config
func ConvertsV2Ray(buf []byte) ([]map[string]any, error) {
	data := DecodeBase64(buf)

	rawLines := bytes.Split(data, []byte("\n"))

	proxies := make([]map[string]any, 0, len(rawLines))
	names := make(map[string]int, 200)
	var xwallTotal int
	var xwallRejected []string

	for lineIdx, raw := range rawLines {
		lineNum := lineIdx + 1
		line := strings.TrimRight(string(raw), " \r")
		if line == "" {
			continue
		}

		scheme, body, found := strings.Cut(line, "://")
		if !found {
			continue
		}

		scheme = strings.ToLower(scheme)
		switch scheme {
		case "hysteria":
			urlHysteria, err := url.Parse(line)
			if err != nil {
				continue
			}

			query := urlHysteria.Query()
			name := uniqueName(names, urlHysteria.Fragment)
			hysteria := make(map[string]any, 20)

			hysteria["name"] = name
			hysteria["type"] = scheme
			hysteria["server"] = urlHysteria.Hostname()
			hysteria["port"] = urlHysteria.Port()
			hysteria["sni"] = query.Get("peer")
			hysteria["obfs"] = query.Get("obfs")
			if alpn := query.Get("alpn"); alpn != "" {
				hysteria["alpn"] = strings.Split(alpn, ",")
			}
			hysteria["auth_str"] = query.Get("auth")
			hysteria["protocol"] = query.Get("protocol")
			up := query.Get("up")
			down := query.Get("down")
			if up == "" {
				up = query.Get("upmbps")
			}
			if down == "" {
				down = query.Get("downmbps")
			}
			hysteria["down"] = down
			hysteria["up"] = up
			hysteria["skip-cert-verify"], _ = strconv.ParseBool(query.Get("insecure"))

			proxies = append(proxies, hysteria)

		case "hysteria2", "hy2", "hysteria2+realm", "hy2+realm":
			realmMode := strings.HasSuffix(scheme, "+realm")
			hopLine, ports := splitHysteria2Ports(line)
			urlHysteria2, err := url.Parse(hopLine)
			if err != nil {
				continue
			}

			query := urlHysteria2.Query()
			name := uniqueName(names, urlHysteria2.Fragment)
			hysteria2 := make(map[string]any, 20)

			hysteria2["name"] = name
			hysteria2["type"] = "hysteria2"
			hysteria2["server"] = urlHysteria2.Hostname()
			if port := urlHysteria2.Port(); port != "" {
				hysteria2["port"] = port
			} else {
				hysteria2["port"] = "443"
			}
			if ports != "" {
				hysteria2["ports"] = ports
			}
			hysteria2["obfs"] = query.Get("obfs")
			hysteria2["obfs-password"] = query.Get("obfs-password")
			hysteria2["sni"] = query.Get("sni")
			hysteria2["skip-cert-verify"], _ = strconv.ParseBool(query.Get("insecure"))
			if alpn := query.Get("alpn"); alpn != "" {
				hysteria2["alpn"] = strings.Split(alpn, ",")
			}
			hysteria2["fingerprint"] = query.Get("pinSHA256")
			hysteria2["down"] = query.Get("down")
			hysteria2["up"] = query.Get("up")
			if realmMode {
				token, _ := url.PathUnescape(urlHysteria2.User.String())
				realmID, _ := url.PathUnescape(strings.TrimPrefix(urlHysteria2.EscapedPath(), "/"))
				hysteria2["realm-opts"] = buildRealmOpts("https://"+urlHysteria2.Host, token, realmID, query["stun"])
				if auth := query.Get("auth"); auth != "" {
					hysteria2["password"] = auth
				}
			} else if auth := urlHysteria2.User.String(); auth != "" {
				// URI userinfo is percent-encoded; authentication expects the original bytes.
				decoded, err := url.PathUnescape(auth)
				if err != nil {
					continue
				}
				hysteria2["password"] = decoded
			}

			proxies = append(proxies, hysteria2)

		case "tuic":
			// A temporary unofficial TUIC share link standard
			// Modified from https://github.com/daeuniverse/dae/discussions/182
			// Changes:
			//   1. Support TUICv4, just replace uuid:password with token
			//   2. Remove `allow_insecure` field
			urlTUIC, err := url.Parse(line)
			if err != nil {
				continue
			}
			query := urlTUIC.Query()

			tuic := make(map[string]any, 20)
			tuic["name"] = uniqueName(names, urlTUIC.Fragment)
			tuic["type"] = scheme
			tuic["server"] = urlTUIC.Hostname()
			tuic["port"] = urlTUIC.Port()
			tuic["udp"] = true
			password, v5 := urlTUIC.User.Password()
			if v5 {
				tuic["uuid"] = urlTUIC.User.Username()
				tuic["password"] = password
			} else {
				tuic["token"] = urlTUIC.User.Username()
			}
			if cc := query.Get("congestion_control"); cc != "" {
				tuic["congestion-controller"] = cc
			}
			if alpn := query.Get("alpn"); alpn != "" {
				tuic["alpn"] = strings.Split(alpn, ",")
			}
			if sni := query.Get("sni"); sni != "" {
				tuic["sni"] = sni
			}
			if query.Get("disable_sni") == "1" {
				tuic["disable-sni"] = true
			}
			if udpRelayMode := query.Get("udp_relay_mode"); udpRelayMode != "" {
				tuic["udp-relay-mode"] = udpRelayMode
			}

			proxies = append(proxies, tuic)

		case "trojan":
			urlTrojan, err := url.Parse(line)
			if err != nil {
				continue
			}

			query := urlTrojan.Query()

			name := uniqueName(names, urlTrojan.Fragment)
			trojan := make(map[string]any, 20)

			trojan["name"] = name
			trojan["type"] = scheme
			trojan["server"] = urlTrojan.Hostname()
			trojan["port"] = urlTrojan.Port()
			trojan["password"] = urlTrojan.User.Username()
			trojan["udp"] = true
			trojan["skip-cert-verify"], _ = strconv.ParseBool(query.Get("allowInsecure"))

			if sni := query.Get("sni"); sni != "" {
				trojan["sni"] = sni
			}
			if alpn := query.Get("alpn"); alpn != "" {
				trojan["alpn"] = strings.Split(alpn, ",")
			}

			network := strings.ToLower(query.Get("type"))
			if network != "" {
				trojan["network"] = network
			}

			switch network {
			case "ws", "httpupgrade":
				headers := make(map[string]any)
				wsOpts := make(map[string]any)

				headers["User-Agent"] = RandUserAgent()

				wsOpts["path"] = query.Get("path")
				wsOpts["headers"] = headers
				if network == "httpupgrade" {
					trojan["network"] = "ws"
					wsOpts["v2ray-http-upgrade"] = true
				}

				trojan["ws-opts"] = wsOpts

			case "grpc":
				grpcOpts := make(map[string]any)
				grpcOpts["grpc-service-name"] = query.Get("serviceName")
				trojan["grpc-opts"] = grpcOpts
			}

			if fingerprint := query.Get("fp"); fingerprint == "" {
				trojan["client-fingerprint"] = "chrome"
			} else {
				trojan["client-fingerprint"] = fingerprint
			}

			if pcs := query.Get("pcs"); pcs != "" {
				trojan["fingerprint"] = pcs
			}

			proxies = append(proxies, trojan)

		case "vless":
			urlVLess, err := url.Parse(line)
			if err != nil {
				continue
			}
			if decodedHost, err := tryDecodeBase64([]byte(urlVLess.Host)); err == nil {
				urlVLess.Host = string(decodedHost)
			}
			query := urlVLess.Query()
			vless := make(map[string]any, 20)
			err = handleVShareLink(names, urlVLess, scheme, vless)
			if err != nil {
				log.Warnln("error:%s line:%s", err.Error(), line)
				continue
			}
			if flow := query.Get("flow"); flow != "" {
				vless["flow"] = strings.ToLower(flow)
			}
			if encryption := query.Get("encryption"); encryption != "" {
				vless["encryption"] = encryption
			}
			proxies = append(proxies, vless)

		case "vmess":
			// V2RayN-styled share link
			// https://github.com/2dust/v2rayN/wiki/%E5%88%86%E4%BA%AB%E9%93%BE%E6%8E%A5%E6%A0%BC%E5%BC%8F%E8%AF%B4%E6%98%8E(ver-2)
			dcBuf, err := tryDecodeBase64([]byte(body))
			if err != nil {
				// Xray VMessAEAD share link
				urlVMess, err := url.Parse(line)
				if err != nil {
					continue
				}
				query := urlVMess.Query()
				vmess := make(map[string]any, 20)
				err = handleVShareLink(names, urlVMess, scheme, vmess)
				if err != nil {
					log.Warnln("error:%s line:%s", err.Error(), line)
					continue
				}
				vmess["alterId"] = 0
				vmess["cipher"] = "auto"
				if encryption := query.Get("encryption"); encryption != "" {
					vmess["cipher"] = encryption
				}
				proxies = append(proxies, vmess)
				continue
			}

			jsonDc := json.NewDecoder(bytes.NewReader(dcBuf))
			values := make(map[string]any, 20)

			if jsonDc.Decode(&values) != nil {
				continue
			}
			tempName, ok := values["ps"].(string)
			if !ok {
				continue
			}
			name := uniqueName(names, tempName)
			vmess := make(map[string]any, 20)

			vmess["name"] = name
			vmess["type"] = scheme
			vmess["server"] = values["add"]
			vmess["port"] = values["port"]
			vmess["uuid"] = values["id"]
			if alterId, ok := values["aid"]; ok {
				vmess["alterId"] = alterId
			} else {
				vmess["alterId"] = 0
			}
			vmess["udp"] = true
			vmess["xudp"] = true
			vmess["tls"] = false
			vmess["skip-cert-verify"] = false

			vmess["cipher"] = "auto"
			if cipher, ok := values["scy"].(string); ok && cipher != "" {
				vmess["cipher"] = cipher
			}

			if sni, ok := values["sni"].(string); ok && sni != "" {
				vmess["servername"] = sni
			}

			network, ok := values["net"].(string)
			if ok {
				network = strings.ToLower(network)
				if values["type"] == "http" {
					network = "http"
				} else if network == "http" {
					network = "h2"
				}
				vmess["network"] = network
			}

			tls, ok := values["tls"].(string)
			if ok {
				tls = strings.ToLower(tls)
				if strings.HasSuffix(tls, "tls") {
					vmess["tls"] = true
				}
				if alpn, ok := values["alpn"].(string); ok {
					vmess["alpn"] = strings.Split(alpn, ",")
				}
			}

			switch network {
			case "http":
				headers := make(map[string]any)
				httpOpts := make(map[string]any)
				if host, ok := values["host"].(string); ok && host != "" {
					headers["Host"] = []string{host}
				}
				httpOpts["path"] = []string{"/"}
				if path, ok := values["path"].(string); ok && path != "" {
					httpOpts["path"] = []string{path}
				}
				httpOpts["headers"] = headers

				vmess["http-opts"] = httpOpts

			case "h2":
				h2Opts := make(map[string]any)
				h2Opts["path"] = "/"
				if path, ok := values["path"].(string); ok && path != "" {
					h2Opts["path"] = path
				}
				if host, ok := values["host"].(string); ok && host != "" {
					h2Opts["host"] = []string{host}
				}
				vmess["h2-opts"] = h2Opts

			case "ws", "httpupgrade":
				headers := make(map[string]any)
				wsOpts := make(map[string]any)
				wsOpts["path"] = "/"
				if network == "httpupgrade" {
					vmess["network"] = "ws"
					wsOpts["v2ray-http-upgrade"] = true
				}
				if host, ok := values["host"].(string); ok && host != "" {
					headers["Host"] = host
				}
				if path, ok := values["path"].(string); ok && path != "" {
					path := path
					pathURL, err := url.Parse(path)
					if err == nil {
						query := pathURL.Query()
						if earlyData := query.Get("ed"); earlyData != "" {
							med, err := strconv.Atoi(earlyData)
							if err == nil {
								switch network {
								case "ws":
									wsOpts["max-early-data"] = med
									wsOpts["early-data-header-name"] = "Sec-WebSocket-Protocol"
								case "httpupgrade":
									wsOpts["v2ray-http-upgrade-fast-open"] = true
								}
								query.Del("ed")
								pathURL.RawQuery = query.Encode()
								path = pathURL.String()
							}
						}
						if earlyDataHeader := query.Get("eh"); earlyDataHeader != "" {
							wsOpts["early-data-header-name"] = earlyDataHeader
						}
					}
					wsOpts["path"] = path
				}
				wsOpts["headers"] = headers
				vmess["ws-opts"] = wsOpts

			case "grpc":
				grpcOpts := make(map[string]any)
				grpcOpts["grpc-service-name"] = values["path"]
				vmess["grpc-opts"] = grpcOpts
			}

			proxies = append(proxies, vmess)

		case "ss":
			urlSS, err := url.Parse(line)
			if err != nil {
				continue
			}

			name := uniqueName(names, urlSS.Fragment)
			port := urlSS.Port()

			if port == "" {
				dcBuf, err := encRaw.DecodeString(urlSS.Host)
				if err != nil {
					continue
				}

				urlSS, err = url.Parse("ss://" + string(dcBuf))
				if err != nil {
					continue
				}
			}

			var (
				cipherRaw = urlSS.User.Username()
				cipher    string
				password  string
			)
			cipher = cipherRaw
			if password, found = urlSS.User.Password(); !found {
				dcBuf, err := base64.RawURLEncoding.DecodeString(cipherRaw)
				if err != nil {
					dcBuf, _ = enc.DecodeString(cipherRaw)
				}
				cipher, password, found = strings.Cut(string(dcBuf), ":")
				if !found {
					continue
				}
				err = VerifyMethod(cipher, password)
				if err != nil {
					dcBuf, _ = encRaw.DecodeString(cipherRaw)
					cipher, password, found = strings.Cut(string(dcBuf), ":")
				}
			}

			ss := make(map[string]any, 10)

			ss["name"] = name
			ss["type"] = scheme
			ss["server"] = urlSS.Hostname()
			ss["port"] = urlSS.Port()
			ss["cipher"] = cipher
			ss["password"] = password
			query := urlSS.Query()
			ss["udp"] = true
			if query.Get("udp-over-tcp") == "true" || query.Get("uot") == "1" {
				ss["udp-over-tcp"] = true
			}
			plugin := query.Get("plugin")
			if strings.Contains(plugin, ";") {
				pluginInfo, _ := url.ParseQuery("pluginName=" + strings.ReplaceAll(plugin, ";", "&"))
				pluginName := pluginInfo.Get("pluginName")
				if strings.Contains(pluginName, "obfs") {
					ss["plugin"] = "obfs"
					ss["plugin-opts"] = map[string]any{
						"mode": pluginInfo.Get("obfs"),
						"host": pluginInfo.Get("obfs-host"),
					}
				} else if strings.Contains(pluginName, "v2ray-plugin") {
					mode := pluginInfo.Get("mode")
					if mode == "" {
						mode = pluginInfo.Get("obfs")
					}
					host := pluginInfo.Get("host")
					if host == "" {
						host = pluginInfo.Get("obfs-host")
					}
					ss["plugin"] = "v2ray-plugin"
					ss["plugin-opts"] = map[string]any{
						"mode": mode,
						"host": host,
						"path": pluginInfo.Get("path"),
						"tls":  strings.Contains(plugin, "tls"),
					}
				}
			}

			proxies = append(proxies, ss)

		case "ssr":
			dcBuf, err := TryDecodeBase64(body)
			if err != nil {
				continue
			}

			// ssr://host:port:protocol:method:obfs:urlsafebase64pass/?obfsparam=urlsafebase64param&protoparam=urlsafebase64param&remarks=urlsafebase64remarks&group=urlsafebase64group&udpport=0&uot=1

			before, after, ok := strings.Cut(string(dcBuf), "/?")
			if !ok {
				continue
			}

			beforeArr := strings.Split(before, ":")

			if len(beforeArr) != 6 {
				continue
			}

			host := beforeArr[0]
			port := beforeArr[1]
			protocol := beforeArr[2]
			method := beforeArr[3]
			obfs := beforeArr[4]
			password := decodeUrlSafe(urlSafe(beforeArr[5]))

			query, err := url.ParseQuery(urlSafe(after))
			if err != nil {
				continue
			}

			remarks := decodeUrlSafe(query.Get("remarks"))
			name := uniqueName(names, remarks)

			obfsParam := decodeUrlSafe(query.Get("obfsparam"))
			protocolParam := decodeUrlSafe(query.Get("protoparam"))

			ssr := make(map[string]any, 20)

			ssr["name"] = name
			ssr["type"] = scheme
			ssr["server"] = host
			ssr["port"] = port
			ssr["cipher"] = method
			ssr["password"] = password
			ssr["obfs"] = obfs
			ssr["protocol"] = protocol
			ssr["udp"] = true

			if obfsParam != "" {
				ssr["obfs-param"] = obfsParam
			}

			if protocolParam != "" {
				ssr["protocol-param"] = protocolParam
			}

			proxies = append(proxies, ssr)

		case "socks", "socks5", "socks5h", "http", "https":
			link, err := url.Parse(line)
			if err != nil {
				continue
			}
			server := link.Hostname()
			if server == "" {
				continue
			}
			portStr := link.Port()
			if portStr == "" {
				continue
			}
			remarks := link.Fragment
			if remarks == "" {
				remarks = fmt.Sprintf("%s:%s", server, portStr)
			}
			name := uniqueName(names, remarks)
			encodeStr := link.User.String()
			var username, password string
			if encodeStr != "" {
				decodeStr := string(DecodeBase64([]byte(encodeStr)))
				splitStr := strings.Split(decodeStr, ":")

				// todo: should use url.QueryUnescape ?
				username = splitStr[0]
				if len(splitStr) == 2 {
					password = splitStr[1]
				}
			}
			socks := make(map[string]any, 10)
			socks["name"] = name
			socks["type"] = func() string {
				switch scheme {
				case "socks", "socks5", "socks5h":
					return "socks5"
				case "http", "https":
					return "http"
				}
				return scheme
			}()
			socks["server"] = server
			socks["port"] = portStr
			socks["username"] = username
			socks["password"] = password
			socks["skip-cert-verify"] = true
			if scheme == "https" {
				socks["tls"] = true
			}

			proxies = append(proxies, socks)

		case "anytls":
			// https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md
			link, err := url.Parse(line)
			if err != nil {
				continue
			}
			username := link.User.Username()
			password, exist := link.User.Password()
			if !exist {
				password = username
			}
			query := link.Query()
			server := link.Hostname()
			if server == "" {
				continue
			}
			portStr := link.Port()
			if portStr == "" {
				continue
			}
			insecure, sni := query.Get("insecure"), query.Get("sni")
			insecureBool := insecure == "1"
			fingerprint := query.Get("hpkp")

			remarks := link.Fragment
			if remarks == "" {
				remarks = fmt.Sprintf("%s:%s", server, portStr)
			}
			name := uniqueName(names, remarks)
			anytls := make(map[string]any, 10)
			anytls["name"] = name
			anytls["type"] = "anytls"
			anytls["server"] = server
			anytls["port"] = portStr
			anytls["username"] = username
			anytls["password"] = password
			anytls["sni"] = sni
			anytls["fingerprint"] = fingerprint
			anytls["skip-cert-verify"] = insecureBool
			anytls["udp"] = true

			proxies = append(proxies, anytls)

		case "mierus":
			urlMieru, err := url.Parse(line)
			if err != nil {
				continue
			}

			query := urlMieru.Query()

			server := urlMieru.Hostname()
			if server == "" {
				continue
			}
			username := urlMieru.User.Username()
			password, _ := urlMieru.User.Password()

			baseName := urlMieru.Fragment
			if baseName == "" {
				baseName = query.Get("profile")
			}
			if baseName == "" {
				baseName = server
			}

			multiplexing := query.Get("multiplexing")
			handshakeMode := query.Get("handshake-mode")
			trafficPattern := query.Get("traffic-pattern")

			portList := query["port"]
			protocolList := query["protocol"]
			if len(portList) == 0 || len(portList) != len(protocolList) {
				continue
			}

			for i, port := range portList {
				protocol := protocolList[i]
				name := uniqueName(names, fmt.Sprintf("%s:%s/%s", baseName, port, protocol))

				mieru := make(map[string]any, 15)
				mieru["name"] = name
				mieru["type"] = "mieru"
				mieru["server"] = server
				mieru["transport"] = protocol
				mieru["udp"] = true
				mieru["username"] = username
				mieru["password"] = password

				if strings.Contains(port, "-") {
					mieru["port-range"] = port
				} else {
					portNum, err := strconv.Atoi(port)
					if err != nil {
						continue
					}
					mieru["port"] = portNum
				}

				if multiplexing != "" {
					mieru["multiplexing"] = multiplexing
				}
				if handshakeMode != "" {
					mieru["handshake-mode"] = handshakeMode
				}
				if trafficPattern != "" {
					mieru["traffic-pattern"] = trafficPattern
				}

				proxies = append(proxies, mieru)
			}

		case "xwall":
			// xwall://<psk>@<host>:<port>?pbk=<pub>&path=<path>[&split_path=<path>][&sni=name][&mode=stream|split|packet-up][&fp=chrome|firefox|safari|randomized][&pool=2][&idle=120s][&h2_streams=1][&dl=host:port][&dl_sni=name][&pcs=sha256hex][&dl_pcs=sha256hex][&cipher=aes-256-gcm]#<NodeName>
			// xwall://<psk>@<host>[:<port>]?mode=xmine&pbk=<pub>[&mc_ver=777][&mc_host=play.example.com][&mc_user=Steve_99][&ul_mbps=4.5][&pool=1][&idle=120s][&cipher=aes-256-gcm]#<NodeName>
			xwallTotal++
			rejectXwall := func(reason string) {
				xwallRejected = append(xwallRejected, fmt.Sprintf("line %d: %s", lineNum, reason))
			}

			link, err := url.Parse(line)
			if err != nil {
				rejectXwall("malformed URI")
				continue
			}
			if link.User == nil || link.User.Username() == "" {
				rejectXwall("missing PSK")
				continue
			}
			if _, hasPass := link.User.Password(); hasPass {
				rejectXwall("unexpected password in userinfo")
				continue
			}
			if link.Path != "" && link.Path != "/" {
				rejectXwall("unexpected URI path")
				continue
			}
			if reason := validateXwallURIFragment(link.Fragment); reason != "" {
				rejectXwall(reason)
				continue
			}
			if link.Host == "" {
				rejectXwall("missing host:port")
				continue
			}
			query, qerr := url.ParseQuery(link.RawQuery)
			if qerr != nil {
				rejectXwall("invalid query string")
				continue
			}
			mode := query.Get("mode")

			var server, portStr string
			if h, p, splitErr := net.SplitHostPort(link.Host); splitErr == nil {
				if h == "" {
					rejectXwall("invalid host:port")
					continue
				}
				portNum, perr := strconv.Atoi(p)
				if perr != nil || portNum < 1 || portNum > 65535 {
					rejectXwall("invalid port")
					continue
				}
				server = h
				portStr = p
			} else if mode == "xmine" {
				// Bare host for XMINE defaults to Minecraft port 25565 directly
				// (without invoking net.DefaultResolver.LookupSRV).
				rawHost := link.Host
				if strings.HasPrefix(rawHost, "[") && strings.HasSuffix(rawHost, "]") {
					bare := rawHost[1 : len(rawHost)-1]
					ip, ipErr := netip.ParseAddr(bare)
					if ipErr != nil || !ip.Is6() {
						rejectXwall("invalid host:port")
						continue
					}
					server = bare
					portStr = "25565"
				} else if !strings.Contains(rawHost, ":") {
					server = rawHost
					portStr = "25565"
				} else {
					rejectXwall("invalid host:port")
					continue
				}
			} else {
				rejectXwall("invalid host:port")
				continue
			}
			queryRejectReason := ""
			for k, vals := range query {
				switch k {
				case "pbk", "sni", "path", "split_path", "mode", "fp", "pool", "idle", "h2_streams", "dl", "cipher", "pcs", "dl_sni", "dl_pcs",
					"mc_ver", "mc_host", "mc_user", "ul_mbps":
				default:
					queryRejectReason = "unknown query parameter"
				}
				if queryRejectReason == "" && len(vals) > 1 {
					queryRejectReason = "duplicate query parameter"
				}
				if queryRejectReason != "" {
					break
				}
			}
			if queryRejectReason != "" {
				rejectXwall(queryRejectReason)
				continue
			}
			pbk := query.Get("pbk")
			if pbk == "" {
				rejectXwall("missing pbk")
				continue
			}
			psk := link.User.Username()
			pskBytes, pskOK := decodeBase64urlKey(psk, 32)
			if !pskOK || !validXwallPSKEntropy(pskBytes) {
				rejectXwall("invalid PSK")
				continue
			}
			pbkBytes, pbkOK := decodeBase64urlKey(pbk, 32)
			if !pbkOK || !validXwallContributoryPublicKey(pbkBytes) {
				rejectXwall("invalid public key")
				continue
			}

			if mode == "xmine" {
				forbiddenReason := ""
				for _, forbidden := range []string{"path", "split_path", "sni", "fp", "h2_streams", "dl", "dl_sni", "pcs", "dl_pcs"} {
					if query.Has(forbidden) {
						forbiddenReason = forbidden + " not allowed for xmine"
						break
					}
				}
				if forbiddenReason != "" {
					rejectXwall(forbiddenReason)
					continue
				}
				if _, ipErr := netip.ParseAddr(server); ipErr != nil {
					if !validXwallXMineServerAddress(server) {
						rejectXwall("invalid server hostname")
						continue
					}
				}

				xwall := make(map[string]any, 12)
				xwall["type"] = "xwall"
				xwall["transport"] = "xmine"
				xwall["server"] = server
				xwall["port"] = portStr
				xwall["psk"] = psk
				xwall["public-key"] = pbk
				xwall["udp"] = true

				xmineOpts := make(map[string]any, 4)
				if query.Has("mc_ver") {
					verStr := query.Get("mc_ver")
					ver, verr := strconv.Atoi(verStr)
					if verr != nil || ver < 766 || ver > 100000 {
						rejectXwall("invalid mc_ver")
						continue
					}
					xmineOpts["protocol-version"] = ver
				}
				if mcHost := query.Get("mc_host"); mcHost != "" {
					if !validXwallXMineServerAddress(mcHost) {
						rejectXwall("invalid mc_host")
						continue
					}
					xmineOpts["server-address"] = mcHost
				}
				if mcUser := query.Get("mc_user"); mcUser != "" {
					if !validXwallXMineUsername(mcUser) {
						rejectXwall("invalid mc_user")
						continue
					}
					xmineOpts["username"] = mcUser
				}
				if ulStr := query.Get("ul_mbps"); ulStr != "" {
					ul, uerr := strconv.ParseFloat(ulStr, 64)
					if uerr != nil || math.IsNaN(ul) || math.IsInf(ul, 0) || (ul != 0 && (ul < 0.5 || ul > 1000.0)) {
						rejectXwall("invalid ul_mbps")
						continue
					}
					if ul > 0 {
						xmineOpts["max-upload-mbps"] = ul
					}
				}
				if len(xmineOpts) > 0 {
					xwall["xmine"] = xmineOpts
				}

				if poolStr := query.Get("pool"); poolStr != "" {
					pool, err := strconv.Atoi(poolStr)
					if err != nil || pool < 1 || pool > 16 {
						rejectXwall("invalid pool")
						continue
					}
					xwall["pool-size"] = pool
				}
				if rawCipher := query.Get("cipher"); rawCipher != "" {
					cipher := strings.ToLower(strings.TrimSpace(rawCipher))
					switch cipher {
					case "chacha20-poly1305", "aes-256-gcm", "aes-128-gcm":
						xwall["cipher"] = cipher
					default:
						rejectXwall("invalid cipher")
						continue
					}
				}
				if idle := query.Get("idle"); idle != "" {
					d, ierr := time.ParseDuration(idle)
					if ierr != nil || d < 0 {
						rejectXwall("invalid idle duration")
						continue
					}
					xwall["idle-pool-timeout"] = idle
				}

				remarks := link.Fragment
				if remarks == "" {
					remarks = fmt.Sprintf("%s:%s", server, portStr)
				}
				xwall["name"] = uniqueName(names, remarks)

				proxies = append(proxies, xwall)
				continue
			}

			xmineOnlyReason := ""
			for _, xmOnly := range []string{"mc_ver", "mc_host", "mc_user", "ul_mbps"} {
				if query.Has(xmOnly) {
					xmineOnlyReason = xmOnly + " requires mode=xmine"
					break
				}
			}
			if xmineOnlyReason != "" {
				rejectXwall(xmineOnlyReason)
				continue
			}

			path := query.Get("path")
			if !validXwallHTTPPath(path) {
				rejectXwall("invalid path")
				continue
			}
			sni := query.Get("sni")
			if sni != "" && !validXwallSNI(sni) {
				rejectXwall("invalid sni")
				continue
			}
			if sni == "" {
				if _, err := netip.ParseAddr(server); err == nil {
					rejectXwall("sni required for IP server")
					continue
				}
				if !validXwallSNI(strings.ToLower(strings.TrimSuffix(server, "."))) {
					rejectXwall("invalid server hostname")
					continue
				}
			}

			xwall := make(map[string]any, 16)
			xwall["type"] = "xwall"
			xwall["server"] = server
			xwall["port"] = portStr
			xwall["psk"] = psk
			xwall["public-key"] = pbk
			xwall["path"] = path
			xwall["udp"] = true

			if poolStr := query.Get("pool"); poolStr != "" {
				pool, err := strconv.Atoi(poolStr)
				if err != nil || pool < 1 || pool > 16 {
					rejectXwall("invalid pool")
					continue
				}
				xwall["pool-size"] = pool
			}

			if mode != "" && mode != "stream" && mode != "split" && mode != "packet-up" {
				rejectXwall("invalid mode")
				continue
			}
			if mode != "" {
				xwall["h2-mode"] = mode
			}
			isSplitFamily := mode == "split" || mode == "packet-up"
			if splitPath := query.Get("split_path"); splitPath != "" {
				if !isSplitFamily {
					rejectXwall("split_path not allowed for stream")
					continue
				}
				if !validXwallHTTPPath(splitPath) {
					rejectXwall("invalid split_path")
					continue
				}
				xwall["split-path"] = splitPath
			}

			if fp := query.Get("fp"); fp != "" {
				switch fp {
				case "chrome", "firefox", "safari", "randomized":
					xwall["client-fingerprint"] = fp
				default:
					rejectXwall("invalid fingerprint")
					continue
				}
			}
			if stStr := query.Get("h2_streams"); stStr != "" {
				streams, serr := strconv.Atoi(stStr)
				if serr != nil || streams < 1 || streams > 4 {
					rejectXwall("invalid h2_streams")
					continue
				}
				xwall["h2-streams"] = streams
			}
			if rawCipher := query.Get("cipher"); rawCipher != "" {
				cipher := strings.ToLower(strings.TrimSpace(rawCipher))
				switch cipher {
				case "chacha20-poly1305", "aes-256-gcm", "aes-128-gcm":
					xwall["cipher"] = cipher
				default:
					rejectXwall("invalid cipher")
					continue
				}
			}
			if idle := query.Get("idle"); idle != "" {
				d, ierr := time.ParseDuration(idle)
				if ierr != nil || d < 0 {
					rejectXwall("invalid idle duration")
					continue
				}
				xwall["idle-pool-timeout"] = idle
			}
			dl := query.Get("dl")
			if dl != "" {
				if !isSplitFamily {
					rejectXwall("dl not allowed for stream")
					continue
				}
				if !validXwallHostPort(dl) {
					rejectXwall("invalid dl host:port")
					continue
				}
				xwall["downlink-addr"] = dl
			}
			if pcs := query.Get("pcs"); pcs != "" {
				if !validXwallCertSHA256(pcs) {
					rejectXwall("invalid pcs")
					continue
				}
				xwall["tls-cert-sha256"] = pcs
			}
			if dlSNI := query.Get("dl_sni"); dlSNI != "" {
				if dl == "" || !validXwallSNI(dlSNI) {
					rejectXwall("invalid dl_sni")
					continue
				}
				xwall["downlink-sni"] = dlSNI
			}
			if dlPCS := query.Get("dl_pcs"); dlPCS != "" {
				if dl == "" || !validXwallCertSHA256(dlPCS) {
					rejectXwall("invalid dl_pcs")
					continue
				}
				xwall["downlink-tls-cert-sha256"] = dlPCS
			}
			if sni != "" {
				xwall["sni"] = sni
			}

			remarks := link.Fragment
			if remarks == "" {
				remarks = fmt.Sprintf("%s:%s", server, portStr)
			}
			xwall["name"] = uniqueName(names, remarks)

			proxies = append(proxies, xwall)
		}
	}

	if len(xwallRejected) > 0 {
		const maxWarnDetails = 10
		details := xwallRejected
		suffix := ""
		if len(details) > maxWarnDetails {
			details = details[:maxWarnDetails]
			suffix = fmt.Sprintf(" (+%d more)", len(xwallRejected)-maxWarnDetails)
		}
		log.Warnln("xwall subscription: rejected %d/%d entries (%s%s)", len(xwallRejected), xwallTotal, strings.Join(details, "; "), suffix)
	}

	if len(proxies) == 0 {
		return nil, fmt.Errorf("convert v2ray subscribe error: format invalid")
	}

	return proxies, nil
}

const maxXwallFragmentRunes = 128

func validateXwallURIFragment(frag string) string {
	if frag == "" {
		return ""
	}
	if !utf8.ValidString(frag) {
		return "fragment contains invalid UTF-8"
	}
	if utf8.RuneCountInString(frag) > maxXwallFragmentRunes {
		return "fragment exceeds 128 characters"
	}
	for _, r := range frag {
		if unicode.IsControl(r) {
			return "control character in fragment"
		}
		if unicode.Is(unicode.Cf, r) {
			return "format character in fragment"
		}
	}
	return ""
}

func uniqueName(names map[string]int, name string) string {
	if index, ok := names[name]; ok {
		index++
		names[name] = index
		name = fmt.Sprintf("%s-%02d", name, index)
	} else {
		index = 0
		names[name] = index
	}
	return name
}

func validXwallHTTPPath(p string) bool {
	if len(p) < 2 || len(p) > 128 || p[0] != '/' {
		return false
	}
	if strings.Contains(p, "..") || strings.Contains(p, "//") {
		return false
	}
	for i := 1; i < len(p); i++ {
		c := p[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '/' || c == '-' || c == '_' || c == '.' || c == '~'
		if !ok {
			return false
		}
	}
	return true
}

func decodeBase64urlKey(s string, size int) ([]byte, bool) {
	if strings.ContainsRune(s, '=') {
		return nil, false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != size {
		return nil, false
	}
	return b, true
}

func validXwallPSKEntropy(psk []byte) bool {
	var seen [256]bool
	distinct := 0
	zeroRun := 0
	for _, v := range psk {
		if !seen[v] {
			seen[v] = true
			distinct++
		}
		if v == 0 {
			zeroRun++
			if zeroRun >= 8 {
				return false
			}
		} else {
			zeroRun = 0
		}
	}
	if distinct < 16 {
		return false
	}
	if len(psk) >= 3 {
		step := psk[1] - psk[0]
		constStep := true
		for i := 2; i < len(psk); i++ {
			if psk[i]-psk[i-1] != step {
				constStep = false
				break
			}
		}
		if constStep {
			return false
		}
	}
	return true
}

func validXwallSNI(sni string) bool {
	if len(sni) == 0 || len(sni) > 253 || sni[0] == '.' || sni[len(sni)-1] == '.' {
		return false
	}
	if _, err := netip.ParseAddr(sni); err == nil {
		return false
	}
	for _, label := range strings.Split(sni, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func validXwallHostPort(addr string) bool {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	port, err := strconv.Atoi(portStr)
	return err == nil && port >= 1 && port <= 65535
}

func validXwallCertSHA256(pin string) bool {
	if len(pin) != 64 {
		return false
	}
	for i := 0; i < len(pin); i++ {
		c := pin[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func validXwallXMineUsername(name string) bool {
	if len(name) < 3 || len(name) > 16 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func validXwallXMineServerAddress(host string) bool {
	if len(host) == 0 || len(host) > 255 || !utf8.ValidString(host) || strings.TrimSpace(host) != host || strings.ContainsAny(host, " \t\r\n/\\") {
		return false
	}
	for _, r := range host {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

var xwallX25519ValidationPrivateKey = [32]byte{
	0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
	0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
	0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
	0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
}

func validXwallContributoryPublicKey(pub []byte) bool {
	curve := ecdh.X25519()
	remote, err := curve.NewPublicKey(pub)
	if err != nil {
		return false
	}
	validationKey, err := curve.NewPrivateKey(xwallX25519ValidationPrivateKey[:])
	if err != nil {
		return false
	}
	shared, err := validationKey.ECDH(remote)
	if err != nil {
		return false
	}
	for _, b := range shared {
		if b != 0 {
			return true
		}
	}
	return false
}
