"""Zero-dependency local `.env` loader and safe key-status diagnostics (never prints secrets)."""

from __future__ import annotations

import os
from pathlib import Path


TRACKED_ENV_GROUPS: dict[str, list[tuple[str, str]]] = {
    "LLM Providers": [
        ("GEMINI_API_KEY", "Google AI Studio (Gemini Flash/Pro)"),
        ("OPENROUTER_API_KEY", "OpenRouter (Claude / GPT / DeepSeek / Qwen)"),
        ("ANTHROPIC_API_KEY", "Anthropic Direct"),
        ("OPENAI_API_KEY", "OpenAI Direct"),
        ("DEEPSEEK_API_KEY", "DeepSeek Direct"),
        ("OLLAMA_HOST", "Local Ollama (TLP:RED Air-Gapped)"),
    ],
    "CTI & Infrastructure APIs": [
        ("ABUSECH_AUTH_KEY", "Abuse.ch (ThreatFox + MalwareBazaar + URLhaus)"),
        ("VT_API_KEY", "VirusTotal Free API v3 (Passive Lookups)"),
        ("URLSCAN_API_KEY", "urlscan.io Search & Favicon Pivoting"),
        ("VALIDIN_API_KEY", "Validin Community Passive DNS"),
        ("OTX_API_KEY", "AlienVault OTX Pulses"),
        ("NVD_API_KEY", "NIST NVD 2.0 (10x Rate Limit)"),
        ("RANSOMWARE_LIVE_API_KEY", "Ransomware.live PRO"),
        ("SHODAN_API_KEY", "Shodan Membership (Favicon / SSL / C2 Search)"),
        ("CENSYS_API_ID", "Censys Search API ID"),
        ("CENSYS_API_SECRET", "Censys Search API Secret"),
    ],
    "ML & Datasets": [
        ("HF_TOKEN", "Hugging Face (External Eval Benchmarks & Models)"),
    ],
}


def _find_dotenv_candidates(explicit_path: str | Path | None = None) -> list[Path]:
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    cwd = Path.cwd()
    candidates.append(cwd / ".env")
    # Also check repo root (two levels above src/kermion/env.py)
    repo_root = Path(__file__).resolve().parent.parent.parent
    if repo_root / ".env" not in candidates:
        candidates.append(repo_root / ".env")
    return candidates


def load_dotenv_if_present(path: str | Path | None = None, override: bool = False) -> Path | None:
    """Load KEY=VALUE lines from local `.env` if present. Never overrides existing env vars by default."""
    for candidate in _find_dotenv_candidates(path):
        if not candidate.is_file():
            continue
        for raw_line in candidate.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            if not key or not val:
                continue
            if override or not os.environ.get(key):
                os.environ[key] = val
        return candidate
    return None


def summarize_configured_keys() -> dict[str, list[dict[str, str | bool]]]:
    """Return safe boolean status for all tracked keys (NEVER returns secret values)."""
    out: dict[str, list[dict[str, str | bool]]] = {}
    for group, items in TRACKED_ENV_GROUPS.items():
        rows: list[dict[str, str | bool]] = []
        for var_name, desc in items:
            raw = os.environ.get(var_name, "").strip()
            rows.append(
                {
                    "var": var_name,
                    "description": desc,
                    "configured": bool(raw),
                }
            )
        out[group] = rows
    return out
