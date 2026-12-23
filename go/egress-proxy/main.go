package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
	"X-Kermion-Proxy-Token",
}

// ProxyServer implements an SSRF-hardened HTTP forward + HTTPS CONNECT egress proxy.
type ProxyServer struct {
	policy    *PolicyEngine
	transport *http.Transport
}

func NewProxyServer(policy *PolicyEngine) *ProxyServer {
	tr := &http.Transport{
		DialContext:           policy.SafeDialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          64,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
	}
	return &ProxyServer{
		policy:    policy,
		transport: tr,
	}
}

func (ps *ProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Direct loopback health endpoint (non-proxy request)
	if r.Method == http.MethodGet && r.URL.Host == "" && r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":    "ok",
			"tlp":       ps.policy.cfg.TLPLevel,
			"airgapped": ps.policy.IsAirgapped(),
		})
		return
	}

	if !ps.policy.AuthorizeRequest(r) {
		ps.policy.audit.Log(AuditEntry{
			Method:     r.Method,
			Host:       r.Host,
			Path:       r.URL.Path,
			StatusCode: http.StatusProxyAuthRequired,
			Allowed:    false,
			Reason:     "proxy authentication failed",
		})
		w.Header().Set("Proxy-Authenticate", `Bearer realm="kermion-egress-proxy"`)
		http.Error(w, "Proxy authentication required", http.StatusProxyAuthRequired)
		return
	}

	if r.Method == http.MethodConnect {
		ps.handleConnect(w, r)
		return
	}
	ps.handleHTTP(w, r)
}

func (ps *ProxyServer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Scheme != "http" && r.URL.Scheme != "https" {
		http.Error(w, "Unsupported proxy scheme (only http/https permitted)", http.StatusBadRequest)
		return
	}
	hostOnly := r.URL.Hostname()
	if err := ps.policy.ValidateHost(hostOnly); err != nil {
		ps.policy.audit.Log(AuditEntry{
			Method:     r.Method,
			Host:       r.URL.Host,
			Path:       r.URL.Path,
			StatusCode: http.StatusForbidden,
			Allowed:    false,
			Reason:     err.Error(),
		})
		http.Error(w, "Kermion Egress Policy Blocked: "+err.Error(), http.StatusForbidden)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	for _, h := range hopByHopHeaders {
		outReq.Header.Del(h)
	}

	// Transport.RoundTrip never follows 3xx redirects automatically (prevents redirect-to-metadata SSRF)
	resp, err := ps.transport.RoundTrip(outReq)
	if err != nil {
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "blocked") || strings.Contains(err.Error(), "rejected") || strings.Contains(err.Error(), "kill-switch") {
			status = http.StatusForbidden
		}
		ps.policy.audit.Log(AuditEntry{
			Method:     r.Method,
			Host:       r.URL.Host,
			Path:       r.URL.Path,
			StatusCode: status,
			Allowed:    false,
			Reason:     err.Error(),
		})
		http.Error(w, "Kermion Egress Proxy Error: "+err.Error(), status)
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		if isHopByHop(k) {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)

	hasher := sha256.New()
	written, _ := io.Copy(io.MultiWriter(w, hasher), resp.Body)
	digest := hex.EncodeToString(hasher.Sum(nil))

	ps.policy.audit.Log(AuditEntry{
		Method:         r.Method,
		Host:           r.URL.Host,
		Path:           r.URL.Path,
		StatusCode:     resp.StatusCode,
		Allowed:        true,
		Reason:         "ok",
		ResponseBytes:  written,
		ResponseSHA256: digest,
	})
}

func (ps *ProxyServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	hostOnly, _, err := net.SplitHostPort(target)
	if err != nil {
		http.Error(w, "Invalid CONNECT target", http.StatusBadRequest)
		return
	}
	if err := ps.policy.ValidateHost(hostOnly); err != nil {
		ps.policy.audit.Log(AuditEntry{
			Method:     http.MethodConnect,
			Host:       target,
			StatusCode: http.StatusForbidden,
			Allowed:    false,
			Reason:     err.Error(),
		})
		http.Error(w, "Kermion Egress Policy Blocked: "+err.Error(), http.StatusForbidden)
		return
	}

	upstream, err := ps.policy.SafeDialContext(r.Context(), "tcp", target)
	if err != nil {
		ps.policy.audit.Log(AuditEntry{
			Method:     http.MethodConnect,
			Host:       target,
			StatusCode: http.StatusForbidden,
			Allowed:    false,
			Reason:     err.Error(),
		})
		http.Error(w, "Kermion Egress Dial Blocked: "+err.Error(), http.StatusForbidden)
		return
	}
	defer upstream.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "CONNECT hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	var wg sync.WaitGroup
	var bytesFromUpstream int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientConn)
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(clientConn, upstream)
		bytesFromUpstream = n
	}()
	wg.Wait()

	ps.policy.audit.Log(AuditEntry{
		Method:        http.MethodConnect,
		Host:          target,
		StatusCode:    http.StatusOK,
		Allowed:       true,
		Reason:        "connect_tunnel_closed",
		ResponseBytes: bytesFromUpstream,
	})
}

func isHopByHop(header string) bool {
	for _, h := range hopByHopHeaders {
		if strings.EqualFold(header, h) {
			return true
		}
	}
	return false
}

func loadConfigFromEnv() Config {
	listen := strings.TrimSpace(os.Getenv("KERMION_PROXY_LISTEN"))
	if listen == "" {
		listen = "127.0.0.1:8088"
	}
	var domains []string
	if raw := strings.TrimSpace(os.Getenv("KERMION_ALLOW_DOMAINS")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				domains = append(domains, p)
			}
		}
	}
	return Config{
		ListenAddr:   listen,
		AuthToken:    strings.TrimSpace(os.Getenv("KERMION_PROXY_TOKEN")),
		TLPLevel:     strings.TrimSpace(os.Getenv("KERMION_TLP_LEVEL")),
		AllowDomains: domains,
		AuditLogPath: strings.TrimSpace(os.Getenv("KERMION_AUDIT_LOG")),
		DialTimeout:  10 * time.Second,
	}
}

func main() {
	cfg := loadConfigFromEnv()
	policy := NewPolicyEngine(cfg)
	proxy := NewProxyServer(policy)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           proxy,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("kermion-egress-proxy listening on %s (TLP=%s, airgapped=%v, allow_domains=%d)",
			cfg.ListenAddr, policy.cfg.TLPLevel, policy.IsAirgapped(), len(policy.cfg.AllowDomains))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("proxy server failed: %v", err)
		}
	}()

	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
