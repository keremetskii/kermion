"""Unified config I/O (JSON, TOML, optional YAML) + safe environment secret resolution."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import tomllib
from typing import Any


ENV_PATTERN = re.compile(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}")
SECRET_KEY_HINTS = ("authorization", "api-key", "api_key", "token", "secret", "password", "passwd", "bearer")


def load_config_file(path: str | Path) -> dict[str, Any]:
    """Load JSON, TOML, or YAML (if PyYAML is installed) config file cleanly."""
    p = Path(path)
    suffix = p.suffix.lower()
    raw = p.read_text(encoding="utf-8")

    if suffix == ".json":
        data = json.loads(raw)
    elif suffix == ".toml":
        data = tomllib.loads(raw)
    elif suffix in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                f"Cannot load YAML file '{p.name}': PyYAML is not installed. "
                "Install `pyyaml` or use `.json`/`.toml` config format."
            ) from exc
        data = yaml.safe_load(raw)
    else:
        # Fallback: try JSON first
        data = json.loads(raw)

    if not isinstance(data, dict):
        raise ValueError(f"Config root in '{p}' must be a mapping/object.")
    return data


def contains_env_reference(value: str) -> bool:
    return bool(ENV_PATTERN.search(value)) or value.startswith(("file:", "keyring:"))


def lint_plaintext_secrets(mapping: dict[str, Any], scope: str = "") -> list[str]:
    """Flag literal hardcoded secrets in headers/env blocks (OWASP MCP01 defense)."""
    violations: list[str] = []
    for k, v in mapping.items():
        if not isinstance(v, str) or not v.strip():
            continue
        low_k = k.lower()
        looks_secret_key = any(h in low_k for h in SECRET_KEY_HINTS)
        looks_bearer_val = v.strip().lower().startswith("bearer ")
        if (looks_secret_key or looks_bearer_val) and not contains_env_reference(v):
            violations.append(
                f"Plaintext secret detected at '{scope}.{k}'. Use '${{ENV_VAR}}' or '${{env:ENV_VAR}}' instead."
            )
    return violations


def resolve_env_vars(value: str, env: dict[str, str] | None = None) -> str:
    """Resolve ${VAR}, ${env:VAR}, and ${VAR:-default} references without failing on defaults."""
    source = env if env is not None else os.environ

    def _replace(match: re.Match[str]) -> str:
        var_name = match.group(1)
        default_val = match.group(2)
        if var_name in source:
            return source[var_name]
        if default_val is not None:
            return default_val
        raise KeyError(f"Required environment variable '{var_name}' is not set.")

    return ENV_PATTERN.sub(_replace, value)
