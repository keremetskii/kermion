package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	metadataV4Prefix    = netip.MustParsePrefix("169.254.0.0/16")
	cgnatV4Prefix       = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkV4Prefix   = netip.MustParsePrefix("198.18.0.0/15")
	reservedV4Prefix    = netip.MustParsePrefix("240.0.0.0/4")
	tailscaleV6Prefix   = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	nat64WellKnown      = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPrefix    = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFourPrefix     = netip.MustParsePrefix("2002::/16")
	teredoPrefix        = netip.MustParsePrefix("2001::/32")
	rfc1918Prefixes     = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	ipv6ULAPrefix = netip.MustParsePrefix("fc00::/7")
)

var blockedHostnames = map[string]struct{}{
	"localhost":                 {},
	"metadata.google.internal":  {},
	"metadata.goog":             {},
	"instance-data":             {},
	"instance-data.ec2.internal": {},
}

// Config configures Kermion's out-of-process Go egress & audit proxy sidecar.
type Config struct {
	ListenAddr            string
	AuthToken             string
	TLPLevel              string
	AllowDomains          []string
	AuditLogPath          string
	DialTimeout           time.Duration
	AllowLoopbackForTests bool
}

// AuditEntry is an append-only JSONL record capturing egress policy decisions & SHA-256 digests.
type AuditEntry struct {
	TimestampUTC   string `json:"timestamp_utc"`
	Method         string `json:"method"`
	Host           string `json:"host"`
	Path           string `json:"path,omitempty"`
	StatusCode     int    `json:"status_code"`
	Allowed        bool   `json:"allowed"`
	Reason         string `json:"reason"`
	ResponseBytes  int64  `json:"response_bytes"`
	ResponseSHA256 string `json:"response_sha256,omitempty"`
}

// AuditLogger appends structured JSONL egress records with mutex synchronization.
type AuditLogger struct {
	mu   sync.Mutex
	path string
}

func NewAuditLogger(path string) *AuditLogger {
	return &AuditLogger{path: strings.TrimSpace(path)}
}

func (a *AuditLogger) Log(entry AuditEntry) {
	if a == nil || a.path == "" {
		return
	}
	if entry.TimestampUTC == "" {
		entry.TimestampUTC = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')

	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(line)
}

// UnwrapEmbeddedIPv4 detects IPv4 addresses smuggled inside IPv6 transition/mapping ranges.
func UnwrapEmbeddedIPv4(addr netip.Addr) (netip.Addr, string, bool) {
	if !addr.IsValid() || addr.Is4() {
		return netip.Addr{}, "", false
	}
	if addr.Is4In6() {
		return addr.Unmap(), "ipv4_mapped_ipv6", true
	}
	b := addr.As16()
	if nat64WellKnown.Contains(addr) || nat64LocalPrefix.Contains(addr) {
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), "nat64_embedded_ipv4", true
	}
	if sixToFourPrefix.Contains(addr) {
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), "6to4_embedded_ipv4", true
	}
	if teredoPrefix.Contains(addr) {
		return netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff}), "teredo_embedded_ipv4", true
	}
	return netip.Addr{}, "", false
}

// CheckIPAllowed deterministically blocks cloud metadata, RFC1918, loopback, CGNAT, Tailscale,
// NAT64, 6to4, Teredo, and IPv4-mapped IPv6 targets at dial time.
func CheckIPAllowed(addr netip.Addr, allowLoopback bool) error {
	if !addr.IsValid() {
		return errors.New("invalid IP address")
	}
	if embedded, kind, ok := UnwrapEmbeddedIPv4(addr); ok {
		return fmt.Errorf("blocked %s smuggling IPv4 %s", kind, embedded.String())
	}
	if addr.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("blocked loopback IP %s", addr.String())
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || metadataV4Prefix.Contains(addr) {
		return fmt.Errorf("blocked link-local/cloud metadata IP %s", addr.String())
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("blocked non-routable IP %s", addr.String())
	}
	if cgnatV4Prefix.Contains(addr) {
		return fmt.Errorf("blocked CGNAT/Tailscale IPv4 %s (100.64.0.0/10)", addr.String())
	}
	if tailscaleV6Prefix.Contains(addr) {
		return fmt.Errorf("blocked Tailscale IPv6 %s (fd7a:115c:a1e0::/48)", addr.String())
	}
	if benchmarkV4Prefix.Contains(addr) {
		return fmt.Errorf("blocked RFC 2544 benchmark IP %s (198.18.0.0/15)", addr.String())
	}
	if reservedV4Prefix.Contains(addr) {
		return fmt.Errorf("blocked reserved IPv4 %s (240.0.0.0/4)", addr.String())
	}
	for _, pfx := range rfc1918Prefixes {
		if pfx.Contains(addr) {
			return fmt.Errorf("blocked RFC1918 private IP %s", addr.String())
		}
	}
	if ipv6ULAPrefix.Contains(addr) || addr.IsPrivate() {
		return fmt.Errorf("blocked private/ULA IP %s", addr.String())
	}
	return nil
}

// PolicyEngine enforces Kermion's network-level TLP air-gap, domain allowlist, auth, and SafeDialContext.
type PolicyEngine struct {
	cfg   Config
	audit *AuditLogger
}

func NewPolicyEngine(cfg Config) *PolicyEngine {
	cfg.TLPLevel = strings.ToUpper(strings.TrimSpace(cfg.TLPLevel))
	if cfg.TLPLevel == "" {
		cfg.TLPLevel = "CLEAR"
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	var cleanedDomains []string
	for _, d := range cfg.AllowDomains {
		norm := strings.ToLower(strings.TrimSpace(d))
		norm = strings.TrimSuffix(norm, ".")
		if norm != "" {
			cleanedDomains = append(cleanedDomains, norm)
		}
	}
	cfg.AllowDomains = cleanedDomains
	return &PolicyEngine{
		cfg:   cfg,
		audit: NewAuditLogger(cfg.AuditLogPath),
	}
}

func (p *PolicyEngine) IsAirgapped() bool {
	return p.cfg.TLPLevel == "RED" || p.cfg.TLPLevel == "AMBER+STRICT"
}

func (p *PolicyEngine) AuthorizeRequest(r *http.Request) bool {
	if p.cfg.AuthToken == "" {
		return true
	}
	expected := []byte(p.cfg.AuthToken)

	if tok := strings.TrimSpace(r.Header.Get("X-Kermion-Proxy-Token")); tok != "" {
		return subtle.ConstantTimeCompare([]byte(tok), expected) == 1
	}
	if auth := strings.TrimSpace(r.Header.Get("Proxy-Authorization")); auth != "" {
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			tok := strings.TrimSpace(auth[7:])
			return subtle.ConstantTimeCompare([]byte(tok), expected) == 1
		}
	}
	return false
}

func (p *PolicyEngine) domainAllowed(host string) bool {
	if len(p.cfg.AllowDomains) == 0 {
		return true
	}
	for _, allowed := range p.cfg.AllowDomains {
		if strings.HasPrefix(allowed, ".") {
			bare := strings.TrimPrefix(allowed, ".")
			if host == bare || strings.HasSuffix(host, allowed) {
				return true
			}
		} else if host == allowed {
			return true
		}
	}
	return false
}

// ValidateHost enforces TLP air-gap kill-switch, internal hostname denials, and domain allowlist.
func (p *PolicyEngine) ValidateHost(rawHost string) error {
	if p.IsAirgapped() {
		return fmt.Errorf("TLP:%s network kill-switch blocks all outbound egress", p.cfg.TLPLevel)
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawHost), "."))
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if host == "" {
		return errors.New("empty destination host")
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		if err := CheckIPAllowed(ip, p.cfg.AllowLoopbackForTests); err != nil {
			return err
		}
		if !p.domainAllowed(host) {
			return fmt.Errorf("destination IP %s is not in KERMION_ALLOW_DOMAINS", host)
		}
		return nil
	}

	if _, blocked := blockedHostnames[host]; blocked {
		if !(host == "localhost" && p.cfg.AllowLoopbackForTests) {
			return fmt.Errorf("blocked internal/metadata hostname %q", host)
		}
	}
	if strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("blocked internal hostname suffix %q", host)
	}
	if !p.domainAllowed(host) {
		return fmt.Errorf("domain %q is not permitted by KERMION_ALLOW_DOMAINS", host)
	}
	return nil
}

// SafeDialContext resolves DNS once, validates EVERY resolved IP against SSRF rules,
// and dials the validated IP literal directly (defeats DNS rebinding / TOCTOU).
func (p *PolicyEngine) SafeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid dial target %q: %w", address, err)
	}
	if err := p.ValidateHost(host); err != nil {
		return nil, err
	}

	var ips []netip.Addr
	if literal, parseErr := netip.ParseAddr(host); parseErr == nil {
		ips = []netip.Addr{literal}
	} else {
		resolved, resErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if resErr != nil {
			return nil, fmt.Errorf("DNS lookup failed for %q: %w", host, resErr)
		}
		if len(resolved) == 0 {
			return nil, fmt.Errorf("DNS lookup returned no IPs for %q", host)
		}
		ips = resolved
	}

	for _, ip := range ips {
		if err := CheckIPAllowed(ip, p.cfg.AllowLoopbackForTests); err != nil {
			return nil, fmt.Errorf("resolved %q -> %s rejected: %w", host, ip.String(), err)
		}
	}

	dialer := &net.Dialer{
		Timeout:   p.cfg.DialTimeout,
		KeepAlive: 30 * time.Second,
	}
	var lastErr error
	for _, ip := range ips {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, fmt.Errorf("dial failed for %q: %w", address, lastErr)
}
