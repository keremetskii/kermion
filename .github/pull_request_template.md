## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] `feat`: New capability or module
- [ ] `fix`: Bug fix or security hardening
- [ ] `perf`: Performance, caching, or telemetry improvement
- [ ] `docs`: Documentation, ADRs, or examples
- [ ] `test` / `ci`: Tests, eval benchmarks, or CI updates

## Security & Trust Boundary Checklist

- [ ] Preserves `TLP:RED` / `TLP:AMBER+STRICT` local-only isolation and `PAP:PASSIVE_ONLY` default
- [ ] Passes all untrusted external text through `SecurityPolicyEngine.quarantine_untrusted_text()`
- [ ] No hardcoded secrets, API keys, `.env` values, or personal filesystem paths
- [ ] Python 3.11 syntax compatibility verified (`pytest -v` passes)
- [ ] If `go/egress-proxy/` touched: `go vet ./...` and `go test -race ./...` pass
- [ ] If `src/kermion/knowledge/data/` touched: `kermion knowledge --verify` passes
