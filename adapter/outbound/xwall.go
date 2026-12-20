package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"

	M "github.com/metacubex/sing/common/metadata"
	"github.com/redwall-core/xwall/v2/pkg/xwallclient"
)

type Xwall struct {
	*Base
	option *XwallOption
	client *xwallclient.Client

	drainMu  sync.Mutex
	draining bool
	closed   bool
	active   int
	drained  chan struct{}
}

type XwallXDropOption struct {
	Backend                 string `proxy:"backend,omitempty"`
	Preset                  string `proxy:"preset,omitempty"`
	Endpoint                string `proxy:"endpoint,omitempty"`
	Region                  string `proxy:"region,omitempty"`
	Bucket                  string `proxy:"bucket,omitempty"`
	Prefix                  string `proxy:"prefix,omitempty"`
	AccessKey               string `proxy:"access-key,omitempty"`
	SecretKey               string `proxy:"secret-key,omitempty"`
	SessionToken            string `proxy:"session-token,omitempty"`
	PathStyle               bool   `proxy:"path-style,omitempty"`
	FolderID                string `proxy:"folder-id,omitempty"`
	ClientID                string `proxy:"client-id,omitempty"`
	ClientSecret            string `proxy:"client-secret,omitempty"`
	RefreshToken            string `proxy:"refresh-token,omitempty"`
	TokenURL                string `proxy:"token-url,omitempty"`
	APIBaseURL              string `proxy:"api-base-url,omitempty"`
	FrontingAddr            string `proxy:"fronting-addr,omitempty"`
	FrontingPort            int    `proxy:"fronting-port,omitempty"`
	Fingerprint             string `proxy:"fingerprint,omitempty"`
	TLSCertSHA256           string `proxy:"tls-cert-sha256,omitempty"`
	TokenTLSCertSHA256      string `proxy:"token-tls-cert-sha256,omitempty"`
	SegmentBytes            int    `proxy:"segment-bytes,omitempty"`
	SendIntervalMs          int    `proxy:"send-interval-ms,omitempty"`
	ActivePollMs            int    `proxy:"active-poll-ms,omitempty"`
	WakeMaxPollMs           int    `proxy:"wake-max-poll-ms,omitempty"`
	SleepPollMs             int    `proxy:"sleep-poll-ms,omitempty"`
	SleepAfterSec           int    `proxy:"sleep-after-sec,omitempty"`
	Concurrency             int    `proxy:"concurrency,omitempty"`
	MissingSegmentTimeoutMs int    `proxy:"missing-segment-timeout-ms,omitempty"`
	SessionTTLSec           int    `proxy:"session-ttl-sec,omitempty"`
	PollJitterPct           *int   `proxy:"poll-jitter-pct,omitempty"`
	NightHours              string `proxy:"night-hours,omitempty"`
	NightUTCOffset          int    `proxy:"night-utc-offset,omitempty"`
	NightScale              int    `proxy:"night-scale,omitempty"`
	DiscoveryMode           string `proxy:"discovery-mode,omitempty"`
	MaxRateMbps             int    `proxy:"max-rate-mbps,omitempty"`
}

type XwallXMineOption struct {
	ProtocolVersion int     `proxy:"protocol-version,omitempty"`
	ServerAddress   string  `proxy:"server-address,omitempty"`
	Username        string  `proxy:"username,omitempty"`
	MaxUploadMbps   float64 `proxy:"max-upload-mbps,omitempty"`
}

type XwallOption struct {
	BasicOption
	Name                  string            `proxy:"name"`
	Transport             string            `proxy:"transport,omitempty"`
	XDrop                 *XwallXDropOption `proxy:"xdrop,omitempty"`
	XMine                 *XwallXMineOption `proxy:"xmine,omitempty"`
	Server                string            `proxy:"server,omitempty"`
	Port                  int               `proxy:"port,omitempty"`
	PSK                   string            `proxy:"psk"`
	PublicKey             string            `proxy:"public-key,omitempty"`
	PBK                   string            `proxy:"pbk,omitempty"`
	SNI                   string            `proxy:"sni,omitempty"`
	Path                  string            `proxy:"path,omitempty"`
	SplitPath             string            `proxy:"split-path,omitempty"`
	H2Mode                string            `proxy:"h2-mode,omitempty"`
	Mode                  string            `proxy:"mode,omitempty"`
	SplitMode             *bool             `proxy:"split-mode,omitempty"`
	MaxEachPostBytes      int               `proxy:"max-each-post-bytes,omitempty"`
	PacketUpConcurrency   int               `proxy:"packet-up-concurrency,omitempty"`
	Fingerprint           string            `proxy:"client-fingerprint,omitempty"`
	FingerprintAlias      string            `proxy:"fingerprint,omitempty"`
	H2Streams             int               `proxy:"h2-streams,omitempty"`
	Cipher                string            `proxy:"cipher,omitempty"`
	PoolSize              int               `proxy:"pool-size,omitempty"`
	DownlinkAddr          string            `proxy:"downlink-addr,omitempty"`
	DownlinkSNI           string            `proxy:"downlink-sni,omitempty"`
	TLSCertSHA256         string            `proxy:"tls-cert-sha256,omitempty"`
	DownlinkTLSCertSHA256 string            `proxy:"downlink-tls-cert-sha256,omitempty"`
	IdlePoolTimeout       string            `proxy:"idle-pool-timeout,omitempty"`
	SkipCertVerify        bool              `proxy:"skip-cert-verify,omitempty"`
	UDP                   *bool             `proxy:"udp,omitempty"`
}

type xwallPermanentError struct {
	err error
}

func (e *xwallPermanentError) Error() string {
	return e.err.Error()
}

func (e *xwallPermanentError) Unwrap() error {
	return e.err
}

func (e *xwallPermanentError) Permanent() bool {
	return true
}

func wrapXwallDialError(err error) error {
	if err == nil {
		return nil
	}
	if xwallclient.IsPermanentError(err) || errors.Is(err, xwallclient.ErrClientClosed) {
		return &xwallPermanentError{err: err}
	}
	return err
}

// DialContext implements C.ProxyAdapter
func (x *Xwall) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	if !x.acquireActive() {
		return nil, wrapXwallDialError(xwallclient.ErrClientClosed)
	}
	host := metadata.Host
	if host == "" {
		if !metadata.DstIP.IsValid() {
			x.releaseActive()
			return nil, errors.New("xwall: destination address is empty")
		}
		host = metadata.DstIP.String()
	}
	c, err := x.client.DialTCP(ctx, host, metadata.DstPort)
	if err != nil {
		x.releaseActive()
		return nil, wrapXwallDialError(err)
	}
	return NewConn(&xwallTrackedConn{Conn: c, release: x.releaseActive}, x), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (x *Xwall) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if !x.udp {
		return nil, errors.New("UDP is not supported")
	}
	if !x.acquireActive() {
		return nil, wrapXwallDialError(xwallclient.ErrClientClosed)
	}
	pc, err := x.client.OpenUDP(ctx)
	if err != nil {
		x.releaseActive()
		return nil, wrapXwallDialError(err)
	}
	return NewPacketConn(N.NewThreadSafePacketConn(&xwallPacketConn{UDPConn: pc, release: x.releaseActive}), x), nil
}

// ProxyInfo implements C.ProxyAdapter
func (x *Xwall) ProxyInfo() C.ProxyInfo {
	info := x.Base.ProxyInfo()
	info.DialerProxy = x.option.DialerProxy
	return info
}

// Close implements C.ProxyAdapter
func (x *Xwall) Close() error {
	x.drainMu.Lock()
	x.draining = true
	x.closed = true
	if x.drained != nil {
		close(x.drained)
		x.drained = nil
	}
	x.drainMu.Unlock()
	return x.client.Close()
}

// StartDrain marks x as draining so no new dials are accepted, and reports
// whether any connections are currently active.
func (x *Xwall) StartDrain() bool {
	x.drainMu.Lock()
	x.draining = true
	hasActive := !x.closed && x.active > 0
	x.drainMu.Unlock()
	return hasActive
}

// DrainAndClose stops accepting new dials on x, waits for any in-flight TCP/UDP
// connections to finish until ctx expires, and then closes the underlying
// xwall client. When there are zero active connections it closes immediately.
func (x *Xwall) DrainAndClose(ctx context.Context) error {
	x.drainMu.Lock()
	x.draining = true
	if x.closed || x.active == 0 {
		x.closed = true
		if x.drained != nil {
			close(x.drained)
			x.drained = nil
		}
		x.drainMu.Unlock()
		return x.client.Close()
	}
	if x.drained == nil {
		x.drained = make(chan struct{})
	}
	waitCh := x.drained
	x.drainMu.Unlock()

	select {
	case <-waitCh:
	case <-ctx.Done():
	}
	return x.Close()
}

func (x *Xwall) acquireActive() bool {
	x.drainMu.Lock()
	if x.draining || x.closed {
		x.drainMu.Unlock()
		return false
	}
	x.active++
	x.drainMu.Unlock()
	return true
}

func (x *Xwall) releaseActive() {
	x.drainMu.Lock()
	if x.active > 0 {
		x.active--
		if x.active == 0 && x.drained != nil {
			close(x.drained)
			x.drained = nil
		}
	}
	x.drainMu.Unlock()
}

func NewXwall(option XwallOption) (*Xwall, error) {
	transport := strings.ToLower(strings.TrimSpace(option.Transport))
	isXDrop := transport == "xdrop"
	isXMine := transport == "xmine"

	port := option.Port
	if !isXDrop {
		if option.XDrop != nil {
			return nil, errors.New("xwall: xdrop config block requires transport: xdrop")
		}
		if option.Server == "" {
			return nil, errors.New("xwall: missing server")
		}
		if isXMine && port == 0 {
			port = 25565
		}
		if port <= 0 || port > 65535 {
			return nil, fmt.Errorf("xwall: invalid port: %d", option.Port)
		}
	}
	if !isXMine && option.XMine != nil {
		return nil, errors.New("xwall: xmine config block requires transport: xmine")
	}
	if option.PSK == "" {
		return nil, errors.New("xwall: missing psk")
	}

	publicKey := option.PublicKey
	if option.PBK != "" {
		if publicKey != "" && publicKey != option.PBK {
			return nil, errors.New("xwall: public-key and pbk conflict")
		}
		publicKey = option.PBK
	}
	if publicKey == "" {
		return nil, errors.New("xwall: missing public-key")
	}
	if !isXDrop && !isXMine && strings.TrimSpace(option.Path) == "" {
		return nil, errors.New("xwall: missing path")
	}

	h2Mode := strings.ToLower(strings.TrimSpace(option.H2Mode))
	if modeAlias := strings.ToLower(strings.TrimSpace(option.Mode)); modeAlias != "" {
		if h2Mode != "" && h2Mode != modeAlias {
			return nil, errors.New("xwall: h2-mode and mode conflict")
		}
		if h2Mode == "" {
			h2Mode = modeAlias
		}
	}
	if option.SplitMode != nil {
		splitStr := "stream"
		if *option.SplitMode {
			splitStr = "split"
		}
		if h2Mode != "" && h2Mode != splitStr {
			return nil, errors.New("xwall: h2-mode and split-mode conflict")
		}
		if h2Mode == "" {
			h2Mode = splitStr
		}
	}

	fingerprint := strings.TrimSpace(option.Fingerprint)
	if fpAlias := strings.TrimSpace(option.FingerprintAlias); fpAlias != "" {
		if fingerprint != "" && !strings.EqualFold(fingerprint, fpAlias) {
			return nil, errors.New("xwall: client-fingerprint and fingerprint conflict")
		}
		if fingerprint == "" {
			fingerprint = fpAlias
		}
	}

	var idlePoolTimeout time.Duration
	if s := strings.TrimSpace(option.IdlePoolTimeout); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			return nil, fmt.Errorf("xwall: invalid idle-pool-timeout %q: %w", option.IdlePoolTimeout, err)
		}
		if d < 0 {
			return nil, fmt.Errorf("xwall: idle-pool-timeout must be >= 0, got %q", option.IdlePoolTimeout)
		}
		if d == 0 {
			idlePoolTimeout = -1 // disable idle pool scale-down
		} else {
			idlePoolTimeout = d
		}
	}

	udp := true
	if option.UDP != nil {
		udp = *option.UDP
	}

	var addr string
	var xdropCfg *xwallclient.XDropConfig
	var xmineCfg *xwallclient.XMineConfig
	if isXDrop {
		if option.XDrop == nil {
			return nil, errors.New("xwall: missing xdrop config block for transport xdrop")
		}
		xd := option.XDrop
		xdFP := strings.TrimSpace(xd.Fingerprint)
		if xdFP == "" {
			xdFP = fingerprint
		}
		xdPin := strings.TrimSpace(xd.TLSCertSHA256)
		if xdPin == "" {
			xdPin = strings.TrimSpace(option.TLSCertSHA256)
		}
		xdropCfg = &xwallclient.XDropConfig{
			Backend:                 xd.Backend,
			Endpoint:                xd.Endpoint,
			Region:                  xd.Region,
			Bucket:                  xd.Bucket,
			Prefix:                  xd.Prefix,
			AccessKey:               xd.AccessKey,
			SecretKey:               xd.SecretKey,
			SessionToken:            xd.SessionToken,
			PathStyle:               xd.PathStyle,
			FolderID:                xd.FolderID,
			ClientID:                xd.ClientID,
			ClientSecret:            xd.ClientSecret,
			RefreshToken:            xd.RefreshToken,
			TokenURL:                xd.TokenURL,
			APIBaseURL:              xd.APIBaseURL,
			FrontingAddr:            xd.FrontingAddr,
			FrontingPort:            xd.FrontingPort,
			Fingerprint:             xdFP,
			TLSCertSHA256:           xdPin,
			TokenTLSCertSHA256:      strings.TrimSpace(xd.TokenTLSCertSHA256),
			Preset:                  xd.Preset,
			SegmentBytes:            xd.SegmentBytes,
			SendIntervalMs:          xd.SendIntervalMs,
			ActivePollMs:            xd.ActivePollMs,
			WakeMaxPollMs:           xd.WakeMaxPollMs,
			SleepPollMs:             xd.SleepPollMs,
			SleepAfterSec:           xd.SleepAfterSec,
			Concurrency:             xd.Concurrency,
			MissingSegmentTimeoutMs: xd.MissingSegmentTimeoutMs,
			SessionTTLSec:           xd.SessionTTLSec,
			NightHours:              xd.NightHours,
			NightUTCOffset:          xd.NightUTCOffset,
			NightScale:              xd.NightScale,
			PollJitterPct:           xd.PollJitterPct,
			DiscoveryMode:           xd.DiscoveryMode,
			MaxRateMbps:             xd.MaxRateMbps,
		}
		backendName := strings.ToLower(strings.TrimSpace(xd.Backend))
		if backendName == "" {
			backendName = "s3"
		}
		addr = "xdrop:" + backendName
	} else {
		// Always pass explicit host:port to xwallclient.Config so xmine never
		// falls back to net.DefaultResolver.LookupSRV (which mihomo disables).
		addr = net.JoinHostPort(option.Server, strconv.Itoa(port))
		if isXMine {
			if h2Mode != "" || option.H2Streams != 0 || option.MaxEachPostBytes != 0 || option.PacketUpConcurrency != 0 {
				return nil, errors.New("xwall: HTTP/2 options (h2-mode, h2-streams, max-each-post-bytes, packet-up-concurrency) are not allowed with transport: xmine")
			}
			xmineCfg = &xwallclient.XMineConfig{}
			if option.XMine != nil {
				xmineCfg.ProtocolVersion = option.XMine.ProtocolVersion
				xmineCfg.ServerAddress = strings.TrimSpace(option.XMine.ServerAddress)
				xmineCfg.Username = strings.TrimSpace(option.XMine.Username)
				xmineCfg.MaxUploadMbps = option.XMine.MaxUploadMbps
			}
		}
	}

	outbound := &Xwall{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Xwall,
			ProviderName: option.ProviderName,
			UDP:          udp,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())

	clientServerAddr := addr
	clientTLSCertSHA256 := option.TLSCertSHA256
	if isXDrop {
		clientServerAddr = ""
		clientTLSCertSHA256 = ""
	}

	client, err := xwallclient.NewClient(xwallclient.Config{
		Transport:             transport,
		XDrop:                 xdropCfg,
		XMine:                 xmineCfg,
		ServerAddr:            clientServerAddr,
		DownlinkAddr:          option.DownlinkAddr,
		DownlinkSNI:           option.DownlinkSNI,
		ServerPubKey:          publicKey,
		PSK:                   option.PSK,
		SNI:                   option.SNI,
		Path:                  option.Path,
		SplitPath:             option.SplitPath,
		H2Mode:                h2Mode,
		MaxEachPostBytes:      option.MaxEachPostBytes,
		PacketUpConcurrency:   option.PacketUpConcurrency,
		Fingerprint:           fingerprint,
		H2Streams:             option.H2Streams,
		Cipher:                option.Cipher,
		PoolSize:              option.PoolSize,
		IdlePoolTimeout:       idlePoolTimeout,
		TLSCertSHA256:         clientTLSCertSHA256,
		DownlinkTLSCertSHA256: option.DownlinkTLSCertSHA256,
		InsecureSkipVerify:    option.SkipCertVerify,
		BaseDialer:            outbound.dialer.DialContext,
	})
	if err != nil {
		return nil, err
	}
	outbound.client = client

	return outbound, nil
}

// xwallTrackedConn decrements the parent Xwall adapter's active connection
// counter once when the proxied TCP stream is closed.
type xwallTrackedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *xwallTrackedConn) Close() error {
	err := c.Conn.Close()
	if c.release != nil {
		c.once.Do(c.release)
	}
	return err
}

func (c *xwallTrackedConn) Upstream() any {
	return c.Conn
}

func (*xwallTrackedConn) XwallGracefulDrain() bool {
	return true
}

// xwallPacketConn adapts the xwall FullCone UDP flow to the address types used
// inside the kernel, preserving domain destinations for remote resolution.
type xwallPacketConn struct {
	*xwallclient.UDPConn
	once    sync.Once
	release func()
}

func (c *xwallPacketConn) Close() error {
	err := c.UDPConn.Close()
	if c.release != nil {
		c.once.Do(c.release)
	}
	return err
}

func (*xwallPacketConn) XwallGracefulDrain() bool {
	return true
}

func (c *xwallPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return c.UDPConn.WriteTo(b, a)
	case *xwallclient.UDPAddr:
		return c.UDPConn.WriteTo(b, a)
	case M.Socksaddr:
		if a.IsFqdn() {
			return c.UDPConn.WriteTo(b, &xwallclient.UDPAddr{Host: a.Fqdn, Port: a.Port})
		}
		return c.UDPConn.WriteTo(b, a.UDPAddr())
	default:
		// xwallclient parses the host:port string form itself and forwards
		// domain destinations without any local DNS resolution.
		return c.UDPConn.WriteTo(b, addr)
	}
}
