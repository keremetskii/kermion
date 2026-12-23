"""Model-Agnostic LLM Router with Hard TLP 2.0 Enforcement, FinOps Budgets & Response Caching.

Supports zero-dependency direct HTTP routing across:
  - Local Ollama (`ollama/<model>`, default `http://127.0.0.1:11434/api/chat`) — required for TLP:AMBER+STRICT & TLP:RED
  - Local vLLM / llama.cpp (`vllm/<model>`, `local/<model>` OpenAI-compatible endpoints)
  - Anthropic Messages API (`anthropic/<model>` or `claude-*`)
  - OpenAI / OpenRouter / DeepSeek (`openai/<model>`, `openrouter/<model>`, `deepseek/<model>`)

Solves the ARTEX token-burn lesson (CrowdStrike observed 1.4B tokens/intrusion in VAPOR PANDA):
  - Hard per-investigation token & USD cost budgets (circuit breaker stops runaway loops).
  - Tiered model profiles: cheap/fast model for extraction/parsing, frontier model only for Planner/ACH.
  - Deterministic SHA-256 request cache so repeated identical prompts cost $0.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from typing import Any, Callable

import requests

from .models import TLPLevel
from .policy import SecurityPolicyEngine


# Approximate reference pricing (USD per 1M tokens: input, output) for FinOps budget governance
MODEL_COST_PER_1M: dict[str, tuple[float, float]] = {
    "ollama/": (0.0, 0.0),
    "vllm/": (0.0, 0.0),
    "local/": (0.0, 0.0),
    "llamacpp/": (0.0, 0.0),
    "deepseek/": (0.27, 1.10),
    "gemini/gemini-2.5-flash-lite": (0.10, 0.40),
    "gemini/gemini-2.5-flash": (0.15, 0.60),
    "gemini/gemini-2.5-pro": (1.25, 10.00),
    "gemini/gemini-3.1-flash-lite-preview": (0.10, 0.40),
    "gemini/gemini-3-flash-preview": (0.20, 0.80),
    "gemini/gemini-3-flash": (0.20, 0.80),
    "gemini/gemini-3.1-pro-preview": (1.25, 10.00),
    "gemini/gemini-3.8-flash": (0.20, 0.80),
    "gemini/gemini-flash-lite-latest": (0.10, 0.40),
    "gemini/gemini-flash-latest": (0.20, 0.80),
    "gemini/gemini-pro-latest": (1.25, 10.00),
    "gemini/": (0.30, 1.20),
    "anthropic/claude-3-5-haiku": (0.80, 4.00),
    "anthropic/claude-3-7-sonnet": (3.00, 15.00),
    "anthropic/claude-sonnet": (3.00, 15.00),
    "openai/gpt-4o-mini": (0.15, 0.60),
    "openai/gpt-4o": (2.50, 10.00),
    "openrouter/": (1.00, 3.00),
}


@dataclass
class TokenBudget:
    max_total_tokens: int = 250_000
    max_cost_usd: float = 2.50
    input_tokens_used: int = 0
    output_tokens_used: int = 0
    estimated_cost_usd: float = 0.0
    cache_hits: int = 0
    calls_made: int = 0
    total_latency_ms: float = 0.0

    @property
    def total_tokens_used(self) -> int:
        return self.input_tokens_used + self.output_tokens_used

    def check_available(self, estimated_next_tokens: int = 1000) -> tuple[bool, str]:
        if self.total_tokens_used + estimated_next_tokens > self.max_total_tokens:
            return False, (
                f"FinOps token budget exhausted ({self.total_tokens_used}/{self.max_total_tokens} tokens)."
            )
        if self.estimated_cost_usd >= self.max_cost_usd and self.max_cost_usd > 0:
            return False, (
                f"FinOps USD budget exhausted (${self.estimated_cost_usd:.4f}/${self.max_cost_usd:.2f})."
            )
        return True, "Budget OK."

    def record(self, model: str, in_tok: int, out_tok: int, latency_ms: float = 0.0) -> None:
        self.input_tokens_used += max(0, in_tok)
        self.output_tokens_used += max(0, out_tok)
        self.calls_made += 1
        self.total_latency_ms = round(self.total_latency_ms + max(0.0, latency_ms), 2)
        in_rate, out_rate = _lookup_rates(model)
        self.estimated_cost_usd = round(
            self.estimated_cost_usd + (in_tok / 1_000_000.0) * in_rate + (out_tok / 1_000_000.0) * out_rate,
            6,
        )


def _lookup_rates(model: str) -> tuple[float, float]:
    low = model.lower()
    for prefix, rates in MODEL_COST_PER_1M.items():
        if low.startswith(prefix):
            return rates
    return (1.50, 6.00)


@dataclass
class LLMRouterConfig:
    planner_model: str = "ollama/qwen2.5:14b"
    fast_model: str = "ollama/qwen2.5:7b"
    ach_model: str = "ollama/qwen2.5:14b"
    local_fallback_model: str = "ollama/qwen2.5:14b"
    ollama_base_url: str = "http://127.0.0.1:11434"
    openai_base_url: str = "https://api.openai.com/v1"
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    deepseek_base_url: str = "https://api.deepseek.com/v1"
    anthropic_base_url: str = "https://api.anthropic.com/v1/messages"
    gemini_base_url: str = "https://generativelanguage.googleapis.com/v1beta"
    timeout_seconds: int = 60
    max_retries: int = 2
    temperature: float = 0.2
    gemini_fast_thinking_budget: int | None = 0

    @classmethod
    def from_env(cls) -> "LLMRouterConfig":
        raw_tb = os.getenv("KERMION_GEMINI_THINKING_BUDGET", "0").strip()
        tb = int(raw_tb) if raw_tb.isdigit() else None
        return cls(
            planner_model=os.getenv("KERMION_PLANNER_MODEL", "ollama/qwen2.5:14b"),
            fast_model=os.getenv("KERMION_FAST_MODEL", "ollama/qwen2.5:7b"),
            ach_model=os.getenv("KERMION_ACH_MODEL", os.getenv("KERMION_PLANNER_MODEL", "ollama/qwen2.5:14b")),
            local_fallback_model=os.getenv("KERMION_LOCAL_MODEL", "ollama/qwen2.5:14b"),
            ollama_base_url=os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/"),
            gemini_fast_thinking_budget=tb,
        )


@dataclass
class LLMResponse:
    text: str
    model: str
    input_tokens: int
    output_tokens: int
    from_cache: bool = False
    tlp_rerouted_to_local: bool = False
    latency_ms: float = 0.0
    raw_metadata: dict[str, Any] = field(default_factory=dict)


TransportFn = Callable[[str, str, list[dict[str, str]], float], tuple[str, int, int]]


class LLMRouter:
    """TLP-enforced, FinOps-budgeted, cache-backed multi-provider LLM router."""

    def __init__(
        self,
        config: LLMRouterConfig | None = None,
        policy: SecurityPolicyEngine | None = None,
        budget: TokenBudget | None = None,
        transport_override: TransportFn | None = None,
    ) -> None:
        self.config = config or LLMRouterConfig.from_env()
        self.policy = policy or SecurityPolicyEngine()
        self.budget = budget or TokenBudget()
        self._transport_override = transport_override
        self._cache: dict[str, LLMResponse] = {}

    def _resolve_endpoint_url(self, model: str) -> str | None:
        """Resolve concrete network endpoint for a model so PolicyEngine can enforce loopback under TLP:RED."""
        low = model.strip().lower()
        if low.startswith("ollama/"):
            return self.config.ollama_base_url
        if low.startswith(("vllm/", "local/", "llamacpp/")):
            return os.getenv("KERMION_LOCAL_OPENAI_URL", "http://127.0.0.1:8000/v1")
        return None

    def select_model_for_role(self, role: str, tlp: TLPLevel) -> tuple[str, bool]:
        """Select tiered model & enforce TLP:RED / AMBER+STRICT local-loopback-only policy."""
        role_map = {
            "planner": self.config.planner_model,
            "fast": self.config.fast_model,
            "ach": self.config.ach_model,
            "reporter": self.config.fast_model,
        }
        chosen = role_map.get(role, self.config.planner_model)
        decision = self.policy.check_llm_route(tlp, chosen, endpoint_url=self._resolve_endpoint_url(chosen))
        if not decision.allowed:
            # Auto-reroute to local model ONLY if local_fallback_model AND its endpoint pass TLP loopback check
            local_url = self._resolve_endpoint_url(self.config.local_fallback_model)
            local_check = self.policy.check_llm_route(tlp, self.config.local_fallback_model, endpoint_url=local_url)
            if not local_check.allowed:
                raise PermissionError(local_check.reason)
            return self.config.local_fallback_model, True
        return chosen, False

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        tlp: TLPLevel = TLPLevel.CLEAR,
        role: str = "planner",
        model_override: str | None = None,
        auto_reroute_local: bool = True,
        temperature: float | None = None,
    ) -> LLMResponse:
        if model_override:
            decision = self.policy.check_llm_route(
                tlp, model_override, endpoint_url=self._resolve_endpoint_url(model_override)
            )
            if not decision.allowed:
                if auto_reroute_local:
                    model = self.config.local_fallback_model
                    rerouted = True
                else:
                    raise PermissionError(decision.reason)
            else:
                model = model_override
                rerouted = False
        else:
            model, rerouted = self.select_model_for_role(role, tlp)

        # Final hard safety double-check including concrete loopback endpoint validation
        final_decision = self.policy.check_llm_route(tlp, model, endpoint_url=self._resolve_endpoint_url(model))
        if not final_decision.allowed:
            raise PermissionError(final_decision.reason)

        temp = self.config.temperature if temperature is None else temperature
        cache_key = hashlib.sha256(
            json.dumps({"m": model, "s": system_prompt, "u": user_prompt, "t": temp}, sort_keys=True).encode("utf-8")
        ).hexdigest()

        if cache_key in self._cache:
            self.budget.cache_hits += 1
            cached = self._cache[cache_key]
            return LLMResponse(
                text=cached.text,
                model=cached.model,
                input_tokens=0,
                output_tokens=0,
                from_cache=True,
                tlp_rerouted_to_local=rerouted,
            )

        est_in = max(1, (len(system_prompt) + len(user_prompt)) // 4)
        ok_budget, budget_msg = self.budget.check_available(est_in + 500)
        if not ok_budget:
            raise RuntimeError(budget_msg)

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

        import time as _time

        t0 = _time.perf_counter()
        if self._transport_override is not None:
            text, in_tok, out_tok = self._transport_override(model, system_prompt, messages, temp)
        else:
            text, in_tok, out_tok = self._dispatch_http_with_retry(model, system_prompt, messages, temp, role=role)
        latency_ms = round((_time.perf_counter() - t0) * 1000.0, 2)

        self.budget.record(model, in_tok, out_tok, latency_ms=latency_ms)
        resp = LLMResponse(
            text=text,
            model=model,
            input_tokens=in_tok,
            output_tokens=out_tok,
            from_cache=False,
            tlp_rerouted_to_local=rerouted,
            latency_ms=latency_ms,
        )
        self._cache[cache_key] = resp
        return resp

    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        required_keys: list[str] | None = None,
        tlp: TLPLevel = TLPLevel.CLEAR,
        role: str = "planner",
        model_override: str | None = None,
    ) -> tuple[dict[str, Any], LLMResponse]:
        """Request strict JSON object output and validate required top-level keys."""
        import re as _re

        resp = self.complete(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            tlp=tlp,
            role=role,
            model_override=model_override,
        )
        cleaned = resp.text.strip()
        fence = _re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned)
        if fence:
            cleaned = fence.group(1).strip()
        parsed = json.loads(cleaned)
        if not isinstance(parsed, dict):
            raise ValueError(f"Expected JSON object from LLM, got {type(parsed).__name__}.")
        if required_keys:
            missing = [k for k in required_keys if k not in parsed]
            if missing:
                raise ValueError(f"LLM JSON response missing required keys: {missing}")
        return parsed, resp

    def _dispatch_http_with_retry(
        self,
        model: str,
        system_prompt: str,
        messages: list[dict[str, str]],
        temperature: float,
        role: str = "planner",
    ) -> tuple[str, int, int]:
        import time as _time

        last_exc: Exception | None = None
        attempts = max(1, self.config.max_retries + 1)
        for attempt in range(attempts):
            try:
                return self._dispatch_http(model, system_prompt, messages, temperature, role=role)
            except requests.HTTPError as exc:
                last_exc = exc
                status = exc.response.status_code if exc.response is not None else 0
                if status not in (429, 500, 502, 503, 504) or attempt == attempts - 1:
                    raise
                _time.sleep(min(2.0 * (2**attempt), 8.0))
            except requests.RequestException as exc:
                last_exc = exc
                if attempt == attempts - 1:
                    raise
                _time.sleep(min(1.0 * (2**attempt), 4.0))
        assert last_exc is not None
        raise last_exc

    def make_report_callback(self, tlp: TLPLevel = TLPLevel.CLEAR) -> Callable[[str, Any, int], str]:
        """Return a drop-in callback compatible with `MicroSlotReportGenerator.generate()`."""
        sys_prompt = (
            "You are a senior Cyber Threat Intelligence analyst writing strict ICD 203 prose. "
            "Follow every constraint verbatim. Never invent CVEs, hashes, IPs, or citations."
        )

        def _cb(slot_prompt: str, slot: Any, attempt: int) -> str:
            res = self.complete(system_prompt=sys_prompt, user_prompt=slot_prompt, tlp=tlp, role="reporter")
            return res.text

        return _cb

    def _dispatch_http(
        self,
        model: str,
        system_prompt: str,
        messages: list[dict[str, str]],
        temperature: float,
        role: str = "planner",
    ) -> tuple[str, int, int]:
        low = model.lower()
        if low.startswith("ollama/"):
            tag = model.split("/", 1)[1]
            url = f"{self.config.ollama_base_url}/api/chat"
            r = requests.post(
                url,
                json={"model": tag, "messages": messages, "stream": False, "options": {"temperature": temperature}},
                timeout=self.config.timeout_seconds,
            )
            r.raise_for_status()
            data = r.json()
            text = data.get("message", {}).get("content", "")
            return text, int(data.get("prompt_eval_count", 0)), int(data.get("eval_count", 0))

        if low.startswith("gemini/") or low.startswith("gemini-"):
            api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or ""
            if not api_key:
                raise RuntimeError("GEMINI_API_KEY or GOOGLE_API_KEY environment variable is required for Gemini models.")
            tag = model.split("/", 1)[1] if "/" in model else model
            url = f"{self.config.gemini_base_url.rstrip('/')}/models/{tag}:generateContent"
            user_turns = [
                {"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]}
                for m in messages
                if m["role"] != "system"
            ]
            gen_cfg: dict[str, Any] = {"temperature": temperature}
            if (
                role in ("fast", "reporter")
                and "flash" in tag.lower()
                and self.config.gemini_fast_thinking_budget is not None
            ):
                gen_cfg["thinkingConfig"] = {"thinkingBudget": self.config.gemini_fast_thinking_budget}
            payload: dict[str, Any] = {
                "contents": user_turns,
                "generationConfig": gen_cfg,
            }
            if system_prompt:
                payload["systemInstruction"] = {"parts": [{"text": system_prompt}]}
            r = requests.post(
                url,
                headers={"x-goog-api-key": api_key, "content-type": "application/json"},
                json=payload,
                timeout=self.config.timeout_seconds,
            )
            if r.status_code == 400 and "thinkingConfig" in gen_cfg:
                # Transparently retry without thinkingConfig on Gemini model variants that do not accept it
                gen_cfg.pop("thinkingConfig", None)
                r = requests.post(
                    url,
                    headers={"x-goog-api-key": api_key, "content-type": "application/json"},
                    json=payload,
                    timeout=self.config.timeout_seconds,
                )
            r.raise_for_status()
            data = r.json()
            candidates = data.get("candidates") or []
            parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
            text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
            usage = data.get("usageMetadata", {})
            return text, int(usage.get("promptTokenCount", 0)), int(usage.get("candidatesTokenCount", 0))

        if low.startswith("anthropic/") or low.startswith("claude-"):
            api_key = os.getenv("ANTHROPIC_API_KEY", "")
            if not api_key:
                raise RuntimeError("ANTHROPIC_API_KEY environment variable is required for Anthropic models.")
            tag = model.split("/", 1)[1] if "/" in model else model
            r = requests.post(
                self.config.anthropic_base_url,
                headers={
                    "x-api-key": api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": tag,
                    "max_tokens": 2048,
                    "temperature": temperature,
                    "system": system_prompt,
                    "messages": [m for m in messages if m["role"] != "system"],
                },
                timeout=self.config.timeout_seconds,
            )
            r.raise_for_status()
            data = r.json()
            blocks = data.get("content", [])
            text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
            usage = data.get("usage", {})
            return text, int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0))

        # OpenAI / DeepSeek / OpenRouter / vLLM OpenAI-compatible Chat Completions
        if low.startswith("openrouter/"):
            base = self.config.openrouter_base_url
            api_key = os.getenv("OPENROUTER_API_KEY", "")
            tag = model.split("/", 1)[1]
        elif low.startswith("deepseek/"):
            base = self.config.deepseek_base_url
            api_key = os.getenv("DEEPSEEK_API_KEY", "")
            tag = model.split("/", 1)[1]
        elif low.startswith(("vllm/", "local/", "llamacpp/")):
            base = os.getenv("KERMION_LOCAL_OPENAI_URL", "http://127.0.0.1:8000/v1")
            api_key = os.getenv("KERMION_LOCAL_API_KEY", "local")
            tag = model.split("/", 1)[1]
        else:
            base = self.config.openai_base_url
            api_key = os.getenv("OPENAI_API_KEY", "")
            tag = model.split("/", 1)[1] if "/" in model else model

        if not api_key:
            raise RuntimeError(f"API key environment variable missing for provider model '{model}'.")

        r = requests.post(
            f"{base.rstrip('/')}/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={"model": tag, "messages": messages, "temperature": temperature},
            timeout=self.config.timeout_seconds,
        )
        r.raise_for_status()
        data = r.json()
        text = data["choices"][0]["message"]["content"]
        usage = data.get("usage", {})
        return text, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0))
