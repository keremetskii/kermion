# Security Policy

> **Project Status: Archived (`v1.0.1`).** This repository is archived as a reference prototype and is no longer actively maintained. All critical findings from the final post-`v1.0.0` security audit were patched in `v1.0.1` prior to archival.

Kermion is a **strictly defensive** Cyber Threat Intelligence framework (`Apache-2.0`, `PAP:PASSIVE_ONLY` by default). Because CTI analysts ingest hostile artifacts—malicious HTML, poisoned WHOIS records, trojanized GitHub PoCs, and untrusted third-party MCP servers—we treat **analyst-side security** as a first-class engineering invariant.

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

1. Use **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability`) on `https://github.com/keremetskii/kermion`.
2. Include a minimal reproduction, affected file/module, and expected vs. observed trust-boundary behavior.
3. We target initial acknowledgement within **72 hours** and prioritize fixes for any TLP leak, SSRF bypass, XSS, or prompt-injection boundary escape.

---

## Enforced Security Invariants

| Domain | Invariant |
| :--- | :--- |
| **TLP 2.0 Air-Gap** | `TLP:RED` and `TLP:AMBER+STRICT` deterministically block cloud LLMs, external OSINT connectors, and disk TTL cache reads/writes. Local LLM endpoints are strictly verified against loopback (`127.0.0.1` / `::1` / `localhost`). |
| **Passive-First OPSEC** | `PAP:PASSIVE_ONLY` is the default. Active target probes fail closed unless `PAP:HITL_ACTIVE` and an explicit HITL approval token are supplied. |
| **SSRF & DNS Rebinding Defense** | Blocks cloud metadata (`169.254.0.0/16`, `metadata.google.internal`), loopback, RFC1918, CGNAT/Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), benchmarking (`198.18.0.0/15`), IPv6 ULA (`fc00::/7`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), IPv4-mapped IPv6 (`::ffff:0:0/96`), and 3xx metadata redirects—enforced both in Python (`policy.py`, `hygiene.py`) and at TCP dial time in `go/egress-proxy/`. |
| **Indirect Prompt Injection** | All untrusted external text is scanned by the Stage-1 ML + Stage-2 LLM cascade and framed inside per-call 64-bit cryptographic nonce envelopes (`ADR-001`) after stripping spoofed tags and bidi Unicode. |
| **MCP Supply-Chain Safety** | External MCP tools are scanned for tool poisoning (`AML.T0060`), pinned by full-manifest SHA-256 (`.kermion/mcp.lock.json`), run with sanitized minimal stdio env, and subject to cross-server TLP lattice / `SensitiveValueIndex` checks. |
| **Web Console & HTML Reports** | Local console binds strictly to `127.0.0.1`, uses constant-time bearer auth (`secrets.compare_digest`), strict CSP, and DOM `textContent`-only rendering (zero `innerHTML`). |
| **Offline Bundle Integrity** | `kermion verify-bundle` validates ZIP archives strictly in-place (zero disk extraction), enforcing zip-bomb, path-traversal, symlink, and duplicate-entry caps before checking SHA-256 manifests and receipts. |

---

## Known Residual Risks (Honest Scope)

- **Host-Level Isolation:** Python workers running without `go/egress-proxy/` rely on application-layer HTTP checks; for hostile or high-sensitivity environments, run Kermion inside an isolated container with all outbound traffic forced through `go/egress-proxy/`.
- **Stage-1 Offline ML Recall Trade-Off:** Without Stage-2 LLM escalation (`offline` / `TLP:RED` mode), the calibrated local TF-IDF/structural classifier achieves `F1=0.8727` (`3.33%` FPR, `PR-AUC=0.9826`, `20%` FNR on subtle bureaucratic social engineering and OOD DE/ES/FR text); enable the 2-stage cascade (`F1=0.9917`, `0%` bypass) whenever untrusted external text feeds a cloud LLM, and always rely on deterministic code-level tool authorization rather than classifier accuracy alone.
- **No Built-In Multi-Tenant Internet SSO/RBAC:** The local Flask Case Cockpit (`src/kermion/web/app.py`) supports concurrent multi-analyst Team Mode (SQLite WAL or PostgreSQL 16 with `X-Kermion-Token` + `X-Kermion-Analyst` audit attribution) strictly for loopback (`127.0.0.1`) or trusted internal VPN deployments—do **not** expose it directly to untrusted networks or the public internet.
