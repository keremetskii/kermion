# Contributing to Kermion

Thank you for helping build evidence-backed, analyst-grade defensive Threat Intelligence tooling.

---

## Development Setup

```bash
git clone https://github.com/keremetskii/kermion.git
cd kermion
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

Run the full Python test suite and offline quantitative eval harness:

```bash
pytest -v
python -m kermion.cli eval --track all --format markdown
```

If modifying the Go egress proxy (`go/egress-proxy/`):

```bash
cd go/egress-proxy
go vet ./...
go test -race -v ./...
go build -o kermion-egress-proxy .
```

---

## Engineering Standards

1. **Conventional Commits (Required):** Every commit must follow `<type>(<scope>): <imperative subject>`:
   - `feat(...)`, `fix(...)`, `perf(...)`, `refactor(...)`, `docs(...)`, `test(...)`, `ci(...)`, `chore(...)`
   - Keep commits **atomic**—one subsystem or logical change per commit.
2. **Python 3.11+ Syntax Compatibility:** GitHub Actions runs on both Python `3.11` and `3.12`. Never use Python 3.12-only syntax (e.g., backslashes inside f-string `{...}` expressions). This is automatically verified by `test_all_python_files_are_python_311_syntax_compatible`.
3. **Zero Hardcoded Secrets or Personal Paths:** Never commit `.env` files, API keys, proprietary threat data, or local absolute paths.
4. **Evidence-First Code:** Any new connector or extractor must mint an immutable SHA-256 `EvidenceReceipt`, respect `SecurityPolicyEngine` (`TLP` + `PAP`), and pass candidate entities through `PivotHygieneEngine`.
5. **Knowledge Pack Provenance:** When updating JSON files under `src/kermion/knowledge/data/`, recompute and update the SHA-256 digests in `sources.json` and verify via `kermion knowledge --verify`.
6. **Strictly Defensive Scope:** Kermion is licensed under `Apache-2.0` for defensive CTI, detection engineering, and AI security research. Do not submit offensive exploitation payloads or active scanning defaults.
