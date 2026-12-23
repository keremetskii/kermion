package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckIPAllowed_BlocksAllSSRFBypassVectors(t *testing.T) {
	cases := []struct {
		ip          string
		wantAllowed bool
	}{
		{"45.133.1.42", true},
		{"2606:4700:4700::1111", true},
		{"169.254.169.254", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"10.0.0.1", false},
		{"172.16.0.5", false},
		{"192.168.1.10", false},
		{"100.64.0.1", false},
		{"100.100.100.100", false},
		{"fd7a:115c:a1e0::1", false},
		{"198.18.0.1", false},
		{"fc00::1", false},
		{"::ffff:169.254.169.254", false},
		{"::ffff:127.0.0.1", false},
		{"64:ff9b::169.254.169.254", false},
		{"64:ff9b:1::10.0.0.1", false},
		{"2002:a9fe:a9fe::1", false},
		{"2001:0000:4136:e378:8000:63bf:3fff:fdd2", false},
	}

	for _, tc := range cases {
		addr, err := netip.ParseAddr(tc.ip)
		if err != nil {
			t.Fatalf("failed to parse %q: %v", tc.ip, err)
		}
		err = CheckIPAllowed(addr, false)
		gotAllowed := (err == nil)
		if gotAllowed != tc.wantAllowed {
			t.Errorf("CheckIPAllowed(%s) allowed=%v (err=%v), want %v", tc.ip, gotAllowed, err, tc.wantAllowed)
		}
	}
}

func TestPolicyEngine_TLPRedAirgapAndDomainAllowlist(t *testing.T) {
	redPolicy := NewPolicyEngine(Config{
		TLPLevel:     "RED",
		AllowDomains: []string{"crt.sh"},
	})
	if !redPolicy.IsAirgapped() {
		t.Fatal("expected TLP:RED to be airgapped")
	}
	if err := redPolicy.ValidateHost("crt.sh"); err == nil {
		t.Fatal("expected TLP:RED to block even allowlisted domain crt.sh")
	}

	strictAmber := NewPolicyEngine(Config{TLPLevel: "AMBER+STRICT"})
	if err := strictAmber.ValidateHost("internetdb.shodan.io"); err == nil {
		t.Fatal("expected TLP:AMBER+STRICT to block outbound host")
	}

	greenPolicy := NewPolicyEngine(Config{
		TLPLevel:     "GREEN",
		AllowDomains: []string{"crt.sh", ".shodan.io"},
	})
	if err := greenPolicy.ValidateHost("crt.sh"); err != nil {
		t.Fatalf("expected crt.sh allowed, got %v", err)
	}
	if err := greenPolicy.ValidateHost("internetdb.shodan.io"); err != nil {
		t.Fatalf("expected internetdb.shodan.io allowed, got %v", err)
	}
	if err := greenPolicy.ValidateHost("attacker.example"); err == nil {
		t.Fatal("expected attacker.example to be blocked by allowlist")
	}
	if err := greenPolicy.ValidateHost("metadata.google.internal"); err == nil {
		t.Fatal("expected metadata.google.internal to be blocked")
	}
}

func TestProxyServer_AuthAuditSHA256AndMetadataBlock(t *testing.T) {
	upstreamBody := `{"ip":"45.133.1.42","ports":[443,8443]}`
	expectedHash := sha256.Sum256([]byte(upstreamBody))
	expectedHex := hex.EncodeToString(expectedHash[:])

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(upstreamBody))
	}))
	defer upstream.Close()

	auditFile := filepath.Join(t.TempDir(), "egress_audit.jsonl")
	policy := NewPolicyEngine(Config{
		AuthToken:             "super-secret-kermion-token",
		TLPLevel:              "CLEAR",
		AuditLogPath:          auditFile,
		AllowLoopbackForTests: true,
	})
	proxySrv := httptest.NewServer(NewProxyServer(policy))
	defer proxySrv.Close()

	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}

	// 1. Missing auth token -> 407 Proxy Authentication Required
	unauthClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	respUnauth, err := unauthClient.Get(upstream.URL + "/intel")
	if err != nil {
		t.Fatalf("unauth request error: %v", err)
	}
	respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 for missing token, got %d", respUnauth.StatusCode)
	}

	// 2. Valid auth token -> 200 OK + exact SHA-256 recorded in JSONL audit log
	authClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			ProxyConnectHeader: http.Header{
				"X-Kermion-Proxy-Token": []string{"super-secret-kermion-token"},
			},
		},
	}
	req, err := http.NewRequest(http.MethodGet, upstream.URL+"/intel", nil)
	if err != nil {
		t.Fatalf("build req: %v", err)
	}
	req.Header.Set("X-Kermion-Proxy-Token", "super-secret-kermion-token")
	respOK, err := authClient.Do(req)
	if err != nil {
		t.Fatalf("auth request error: %v", err)
	}
	bodyBytes, _ := io.ReadAll(respOK.Body)
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || string(bodyBytes) != upstreamBody {
		t.Fatalf("unexpected proxied response: status=%d body=%q", respOK.StatusCode, string(bodyBytes))
	}

	// 3. Direct request to AWS/GCP cloud metadata IP -> 403 Forbidden even when AllowLoopbackForTests=true
	metaReq, _ := http.NewRequest(http.MethodGet, "http://169.254.169.254/latest/meta-data/", nil)
	metaReq.Header.Set("X-Kermion-Proxy-Token", "super-secret-kermion-token")
	respMeta, err := authClient.Do(metaReq)
	if err != nil {
		t.Fatalf("metadata req error: %v", err)
	}
	respMeta.Body.Close()
	if respMeta.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for 169.254.169.254, got %d", respMeta.StatusCode)
	}

	// 4. Verify JSONL audit file recorded the exact SHA-256 digest of upstreamBody
	f, err := os.Open(auditFile)
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer f.Close()
	foundDigest := false
	foundMetaBlock := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var entry AuditEntry
		if err := json.Unmarshal(sc.Bytes(), &entry); err != nil {
			t.Fatalf("invalid jsonl audit entry: %v", err)
		}
		if entry.Allowed && entry.ResponseSHA256 == expectedHex {
			foundDigest = true
		}
		if !entry.Allowed && strings.Contains(entry.Host, "169.254.169.254") {
			foundMetaBlock = true
		}
	}
	if !foundDigest {
		t.Fatalf("audit log did not record expected response SHA-256 %s", expectedHex)
	}
	if !foundMetaBlock {
		t.Fatal("audit log did not record 169.254.169.254 SSRF block")
	}
}
