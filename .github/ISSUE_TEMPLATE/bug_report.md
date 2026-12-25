---
name: Bug report
about: Report a bug, false positive/negative, or trust-boundary regression in Kermion
title: "[Bug]: "
labels: bug
---

## Summary

<!-- Clear, concise description of the bug or unexpected behavior. -->

## Environment

- **Kermion version:** `1.0.0` (or git commit SHA)
- **Python version:** (e.g., `3.11.9` / `3.12.3`)
- **OS:** (e.g., Ubuntu 24.04 / macOS / Windows)
- **Mode:** (CLI / MCP Sidecar `--toolset sidecar` / `kermion mcp-proxy` / Web Case Cockpit / Go Egress Proxy)

## Minimal Reproduction

```bash
# Exact command or minimal Python snippet (please use anonymized/synthetic indicators only!)
```

## Expected Behavior

<!-- What you expected to happen. -->

## Actual Behavior / Traceback

```text
# Paste error output here (scrub any API keys, internal hostnames, or TLP:AMBER/RED telemetry!)
```

> **Security Note:** For suspected TLP leaks, SSRF bypasses, prompt-injection boundary escapes, or XSS vulnerabilities, please use **GitHub Private Vulnerability Reporting** (`Security -> Advisories`) instead of a public issue (see `SECURITY.md`).
