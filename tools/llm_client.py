import os
import json
import asyncio
import logging
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from openai import AsyncOpenAI

load_dotenv(Path(__file__).resolve().parents[1] / "config" / ".env")

logger = logging.getLogger("ir_agent.llm")

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"

_RATE_LIMIT_ERRORS = {"rate_limit_exceeded", "429", "503", "rate_limit", "RATE_LIMIT"}
_RETRY_ERRORS = {429, 503, 500, 502, 504}


def _build_fallback_chains() -> dict:
    return {
        "fast": [
            {"provider": "gemini", "model": os.getenv("FAST_MODEL_GEMINI", "")},
            {"provider": "openrouter", "model": os.getenv("FAST_MODEL_OPENROUTER", "")},
            {"provider": "openrouter", "model": os.getenv("FAST_MODEL_OPENROUTER_FALLBACK", "")},
        ],
        "mid": [
            {"provider": "openrouter", "model": os.getenv("MID_MODEL_OPENROUTER", "")},
            {"provider": "openrouter", "model": os.getenv("MID_MODEL_OPENROUTER_FALLBACK", "")},
        ],
        "heavy": [
            {"provider": "openrouter", "model": os.getenv("HEAVY_MODEL_OPENROUTER", "")},
            {"provider": "openrouter", "model": os.getenv("HEAVY_MODEL_OPENROUTER_FALLBACK", "")},
            {"provider": "openrouter", "model": os.getenv("HEAVY_MODEL_OPENROUTER_FALLBACK_2", "")},
        ],
    }


FALLBACK_CHAINS = _build_fallback_chains()


class RateLimiter:
    def __init__(self, rpm: int = 15):
        self.rpm = rpm
        self.window = deque()
        self._lock = asyncio.Lock()

    async def acquire(self):
        while True:
            sleep_time = 0.0
            async with self._lock:
                now = datetime.utcnow().timestamp()
                cutoff = now - 60
                while self.window and self.window[0] < cutoff:
                    self.window.popleft()
                if len(self.window) < self.rpm:
                    self.window.append(now)
                    return
                sleep_time = max(0.0, 60 - (now - self.window[0]))
            if sleep_time > 0:
                logger.warning(f"[RateLimit] RPM limit hit, sleeping {sleep_time:.1f}s")
                await asyncio.sleep(sleep_time)


class DailyLimiter:
    def __init__(self, daily_limit: int = 500):
        self.daily_limit = daily_limit
        self.window = deque()
        self._lock = asyncio.Lock()

    async def acquire(self):
        while True:
            sleep_time = 0.0
            async with self._lock:
                now = datetime.utcnow()
                day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
                cutoff = day_start.timestamp()
                while self.window and self.window[0] < cutoff:
                    self.window.popleft()
                if len(self.window) < self.daily_limit:
                    self.window.append(now.timestamp())
                    return
                sleep_time = max(1.0, 86400 - (now.timestamp() - cutoff))
            logger.warning(
                f"[RateLimit] Daily limit hit ({self.daily_limit}), sleeping {min(sleep_time, 60):.0f}s"
            )
            await asyncio.sleep(min(sleep_time, 60))

    def reset(self):
        self.window.clear()


class TokenLimiter:
    def __init__(self, tpm_limit: int = 250000):
        self.tpm_limit = tpm_limit
        self.tokens_used = 0
        self.window = deque()
        self._lock = asyncio.Lock()

    def _count_tokens(self, messages: list[dict]) -> int:
        total = 0
        for msg in messages:
            total += len(msg.get("content", "").split())
        return total * 2

    async def acquire(self, messages: list[dict]):
        tokens_this_call = self._count_tokens(messages)
        while True:
            sleep_time = 0.0
            async with self._lock:
                now = datetime.utcnow().timestamp()
                cutoff = now - 60
                while len(self.window) >= 2 and self.window[0] < cutoff:
                    _ts = self.window.popleft()
                    old_tokens = self.window.popleft()
                    self.tokens_used = max(0, self.tokens_used - old_tokens)

                if self.tokens_used + tokens_this_call <= self.tpm_limit:
                    self.window.append(now)
                    self.window.append(tokens_this_call)
                    self.tokens_used += tokens_this_call
                    return

                if len(self.window) >= 2:
                    oldest_ts = self.window[0]
                    sleep_time = max(0.1, 60 - (now - oldest_ts))
                else:
                    sleep_time = 1.0
            logger.warning(f"[RateLimit] TPM limit would be exceeded, sleeping {sleep_time:.1f}s")
            await asyncio.sleep(sleep_time)

    def reset(self):
        self.tokens_used = 0
        self.window.clear()


_gemini_rpm = RateLimiter(rpm=15)
_gemini_daily = DailyLimiter(daily_limit=500)
_gemini_tpm = TokenLimiter(tpm_limit=250000)

_openrouter_rpm = RateLimiter(rpm=15)
_openrouter_daily = DailyLimiter(daily_limit=1000)


def _get_client(provider: str) -> tuple[AsyncOpenAI, str]:
    if provider == "openrouter":
        api_key = os.getenv("OPENROUTER_API_KEY", "")
        client = AsyncOpenAI(base_url=OPENROUTER_BASE_URL, api_key=api_key)
    elif provider == "gemini":
        api_key = os.getenv("GEMINI_API_KEY", "")
        client = AsyncOpenAI(base_url=GEMINI_BASE_URL, api_key=api_key)
    else:
        raise ValueError(f"Unknown provider: {provider}")
    return client, api_key


async def _call_with_fallback(
    messages: list[dict],
    tier: str,
    response_format: dict | None = None,
    extra_kwargs: dict | None = None,
) -> tuple[str, str]:
    chain = FALLBACK_CHAINS.get(tier, FALLBACK_CHAINS["fast"])
    last_error = None

    # Try to get Langfuse client for tracing
    langfuse = None
    try:
        from langfuse import Langfuse
        from dotenv import load_dotenv
        import os
        load_dotenv(Path(__file__).resolve().parents[1] / "config" / ".env")
        lf_public = os.getenv("LANGFUSE_PUBLIC_KEY", "")
        lf_secret = os.getenv("LANGFUSE_SECRET_KEY", "")
        lf_host = os.getenv("LANGFUSE_HOST") or os.getenv("LANGFUSE_BASE_URL") or "https://cloud.langfuse.com"
        if not lf_public or not lf_secret:
            raise RuntimeError("Langfuse keys missing")
        langfuse = Langfuse(
            public_key=lf_public,
            secret_key=lf_secret,
            host=lf_host,
        )
    except Exception:
        pass

    observation = None
    if langfuse:
        try:
            observation = langfuse.start_observation(
                name=f"llm-{tier}",
                type="generation",
                input={"messages": messages, "tier": tier},
                metadata={"tier": tier}
            )
        except Exception:
            observation = None

    for attempt in chain:
        provider = attempt["provider"]
        model = attempt["model"]

        if not model:
            continue

        try:
            client, api_key = _get_client(provider)

            if not api_key:
                last_error = f"No API key for {provider}"
                logger.warning(f"[LLM] No API key for {provider}, skipping")
                continue

            if provider == "gemini":
                await _gemini_rpm.acquire()
                await _gemini_daily.acquire()
                await _gemini_tpm.acquire(messages)
            elif provider == "openrouter":
                await _openrouter_rpm.acquire()
                await _openrouter_daily.acquire()

            kwargs = {
                "model": model,
                "messages": messages,
                "temperature": 0.1,
            }
            if response_format:
                kwargs["response_format"] = response_format
            if extra_kwargs:
                kwargs.update(extra_kwargs)

            response = await client.chat.completions.create(**kwargs)
            content = response.choices[0].message.content

            if content is None:
                last_error = f"{provider}/{model} returned None content (possible tool-call-only response)"
                logger.warning(f"[LLM] {last_error}, trying next")
                continue

            logger.info(f"[LLM] {tier.upper()} succeeded with {provider}/{model}")

            if observation:
                try:
                    observation.end(
                        output={"response": content, "model": model, "provider": provider},
                        metadata={"model": model, "provider": provider}
                    )
                except Exception:
                    pass

            return content, f"{provider}/{model}"

        except Exception as e:
            error_str = str(e).lower()
            last_error = str(e)
            is_rate_limit = any(x in error_str for x in _RATE_LIMIT_ERRORS)
            is_retryable = any(str(code) in error_str for code in _RETRY_ERRORS) or is_rate_limit

            if is_retryable:
                logger.warning(f"[LLM] {provider}/{model} retriable error: {e}, trying next")
                continue
            else:
                logger.warning(f"[LLM] {provider}/{model} error: {e}, trying next")
                continue

    logger.error(f"[LLM] All {tier} providers failed. Last error: {last_error}")
    raise RuntimeError(f"All {tier} LLM providers failed: {last_error}")


async def call_fast_llm(
    messages: list[dict],
    response_format: dict | None = None,
) -> tuple[str, str]:
    return await _call_with_fallback(messages, "fast", response_format)


async def call_mid_llm(
    messages: list[dict],
    response_format: dict | None = None,
) -> tuple[str, str]:
    return await _call_with_fallback(messages, "mid", response_format)


async def call_heavy_llm(
    messages: list[dict],
    response_format: dict | None = None,
) -> tuple[str, str]:
    return await _call_with_fallback(messages, "heavy", response_format)
