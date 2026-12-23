# Kermion Go Egress Proxy Sidecar (`CF-021`)

Zero-dependency **Go 1.22** out-of-process HTTP/HTTPS `CONNECT` egress proxy enforcing Kermion's network trust boundary independently of Python worker processes.

## Enforced Controls

1. **Network-Level TLP Air-Gap Kill-Switch:** `KERMION_TLP_LEVEL=RED` or `AMBER+STRICT` deterministically blocks **every** outbound request and `CONNECT` tunnel at the proxy layer.
2. **Anti-DNS-Rebinding `SafeDialContext`:** Resolves DNS once, checks **every** returned IP against cloud metadata (`169.254.0.0/16`), loopback, RFC1918, CGNAT/Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), RFC 2544 (`198.18.0.0/15`), IPv6 ULA (`fc00::/7`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), and IPv4-mapped IPv6 (`::ffff:0:0/96`), then dials the validated literal IP directly.
3. **No Silent Redirect Following:** Uses `http.Transport.RoundTrip` directly so a hostile `302 -> http://169.254.169.254/` can never hijack egress.
4. **Domain Allowlist (`KERMION_ALLOW_DOMAINS`):** Optional comma-separated exact domains or `.suffix` allowlist (e.g. `crt.sh,.shodan.io,api.first.org`).
5. **Constant-Time Auth (`subtle.ConstantTimeCompare`):** Optional `KERMION_PROXY_TOKEN` enforced via `X-Kermion-Proxy-Token` or `Proxy-Authorization: Bearer`.
6. **SHA-256 JSONL Audit Ledger (`KERMION_AUDIT_LOG`):** Records every allowed/blocked decision plus response byte count and exact SHA-256 digest of forwarded bodies.

## Quickstart

```bash
cd go/egress-proxy
go test -race -v ./...
go build -o kermion-egress-proxy .

KERMION_PROXY_LISTEN=127.0.0.1:8088 \
KERMION_TLP_LEVEL=GREEN \
KERMION_ALLOW_DOMAINS="internetdb.shodan.io,crt.sh,rdap.arin.net,api.first.org" \
KERMION_AUDIT_LOG=/tmp/kermion_egress.jsonl \
./kermion-egress-proxy
```

Route Kermion connectors through the sidecar:

```bash
export HTTP_PROXY=http://127.0.0.1:8088
export HTTPS_PROXY=http://127.0.0.1:8088
```
