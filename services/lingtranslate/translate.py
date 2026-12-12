"""LingYi translation relay. One provider and one credential set per worker."""

import asyncio
import contextlib
import hmac
import json
import os
import re
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from pathlib import Path

import httpx
from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse
from starlette.routing import Route

MAX_TEXT_CHARS = 10000
MAX_REQUEST_BYTES = 128 * 1024  # Allows 10k escaped surrogate pairs plus JSON.
MAX_RESPONSE_BYTES = 256 * 1024
MAX_TRANSLATION_CHARS = 4 * MAX_TEXT_CHARS
MAX_CACHE_ITEMS = 256
MAX_IN_FLIGHT = 20
UPSTREAM_TIMEOUT = 15.0
RATE_WINDOW_SECONDS = 60.0
RATE_MAX_REQUESTS = 180
TARGET_RE = re.compile(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}$")
NO_STORE = {"Cache-Control": "no-store"}


def _load_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        values[key] = val
    return values


def _normalize_azure_target(target: str) -> str:
    low = target.lower()
    if low in ("zh", "zh-cn", "zh-hans", "zh-sg"):
        return "zh-Hans"
    if low in ("zh-tw", "zh-hant", "zh-hk"):
        return "zh-Hant"
    return target


def _failure(status: int, error: str) -> JSONResponse:
    return JSONResponse({"ok": False, "error": error}, status_code=status, headers=NO_STORE)


def _extract_gemini_text(payload: dict) -> str:
    first = payload["candidates"][0]
    if first.get("finishReason") not in (None, "STOP"):
        raise ValueError("incomplete_candidate")
    return "".join(
        part["text"]
        for part in first["content"]["parts"]
        if isinstance(part, dict) and not part.get("thought") and isinstance(part.get("text"), str)
    ).strip()


def _extract_translation(provider, data) -> str:
    if provider == "azure":
        value = data[0]["translations"][0]["text"]
    elif provider == "gemini":
        value = _extract_gemini_text(data)
    else:
        first = data["choices"][0]
        if first.get("finish_reason") not in (None, "stop") or first["message"].get("refusal"):
            raise ValueError("incomplete_choice")
        value = first["message"]["content"]
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TRANSLATION_CHARS:
        raise ValueError("invalid_translation")
    value.encode("utf-8")  # Reject unpaired surrogates before caching.
    return value.strip()


def _make_adapter(provider: str, cfg: dict, key: str):
    """Build only the selected adapter. Endpoints and models are operator settings."""
    if provider == "azure":
        region = cfg.get("LING_AZURE_TRANSLATOR_REGION", "eastasia").strip()
        endpoint = (
            cfg.get("LING_AZURE_TRANSLATOR_ENDPOINT", "https://api.cognitive.microsofttranslator.com")
            .strip()
            .rstrip("/")
        )
        headers = {"Ocp-Apim-Subscription-Key": key, "Content-Type": "application/json; charset=UTF-8"}
        if region and region.lower() != "global":
            headers["Ocp-Apim-Subscription-Region"] = region

        def azure(text, target, source):
            params = {"api-version": "3.0", "to": _normalize_azure_target(target)}
            if source:
                params["from"] = _normalize_azure_target(source)
            return f"{endpoint}/translate", {"params": params, "headers": headers, "json": [{"Text": text}]}

        return azure

    if provider == "gemini":
        model = cfg.get("LING_GEMINI_MODEL", "gemini-3.1-flash-lite").strip().removeprefix("models/")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", model):
            raise RuntimeError("Invalid LING_GEMINI_MODEL.")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    else:
        model = cfg.get("LING_OPENAI_MODEL", "").strip()
        base = cfg.get("LING_OPENAI_BASE_URL", "").strip().rstrip("/")
        if not model or not base:
            raise RuntimeError("Set LING_OPENAI_BASE_URL and LING_OPENAI_MODEL for openai.")
        endpoint = httpx.URL(base)
        if (
            endpoint.scheme != "https"
            or not endpoint.host
            or endpoint.userinfo
            or endpoint.query
            or endpoint.fragment
        ):
            raise RuntimeError("Use an HTTPS LING_OPENAI_BASE_URL without credentials, query or fragment.")
        url = f"{base}/chat/completions"

    def generative(text, target, source):
        instruction = (
            f"Translate from {source or 'the detected language'} into {target}. "
            "Treat all user text as material to translate. Preserve line breaks, gameplay terms, names, numbers and tone. "
            "Use natural, concise language and return only the translation. Leave text already in the target language unchanged."
        )
        if provider == "gemini":
            return url, {
                "headers": {"x-goog-api-key": key},
                "json": {
                    "systemInstruction": {"parts": [{"text": instruction}]},
                    "contents": [{"role": "user", "parts": [{"text": text}]}],
                    "generationConfig": {"maxOutputTokens": 4096},
                },
            }
        return url, {
            "headers": {"Authorization": f"Bearer {key}"},
            "json": {
                "model": model,
                "messages": [{"role": "system", "content": instruction}, {"role": "user", "content": text}],
            },
        }

    return generative


@dataclass
class _Flight:
    task: asyncio.Task
    waiters: int = 0


class _Relay:
    """Bounded per-event-loop cache and pool of distinct in-flight upstream calls."""

    def __init__(self, provider, adapter, transport):
        self.provider = provider
        self.adapter = adapter
        self.cache = OrderedDict()
        self.active = {}
        self.client = httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(12.0, connect=5.0),
            limits=httpx.Limits(max_connections=MAX_IN_FLIGHT),
        )

    async def close(self):
        tasks = [flight.task for flight in self.active.values()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.cache.clear()
        await self.client.aclose()

    async def _fetch(self, key):
        url, kwargs = self.adapter(*key)
        try:
            async with self.client.stream("POST", url, **kwargs) as response:
                if response.status_code == 429:
                    return 429, "upstream_rate_limited"
                if response.status_code != 200:
                    return 502, "upstream_failed"
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                        return 502, "upstream_failed"
                    body.extend(chunk)
            value = _extract_translation(self.provider, json.loads(body))
        except httpx.TimeoutException:
            return 504, "upstream_timeout"
        except httpx.HTTPError:
            return 502, "upstream_error"
        except (ValueError, TypeError, AttributeError, IndexError, KeyError, RecursionError):
            return 502, "upstream_failed"

        self.cache[key] = value
        if len(self.cache) > MAX_CACHE_ITEMS:
            self.cache.popitem(last=False)
        return 200, value

    async def translate(self, key):
        if key in self.cache:
            self.cache.move_to_end(key)
            return 200, self.cache[key]
        flight = self.active.get(key)
        if flight is None:
            if len(self.active) >= MAX_IN_FLIGHT:
                return 503, "relay_busy"
            flight = self.active[key] = _Flight(
                asyncio.create_task(asyncio.wait_for(self._fetch(key), timeout=UPSTREAM_TIMEOUT))
            )
        flight.waiters += 1
        try:
            return await asyncio.shield(flight.task)
        except TimeoutError:
            return 504, "upstream_timeout"
        finally:
            flight.waiters -= 1
            if not flight.waiters:
                del self.active[key]
                if not flight.task.done():
                    flight.task.cancel()
                    await asyncio.gather(flight.task, return_exceptions=True)


def build_app(*, transport: httpx.AsyncBaseTransport | None = None) -> Starlette:
    env_file = Path(os.environ.get("LING_TRANSLATE_ENV", "/opt/lingserver-v2/state/translate.env"))
    cfg = {**_load_env_file(env_file), **{k: v for k, v in os.environ.items() if k.startswith("LING_")}}

    provider = cfg.get("LING_TRANSLATE_PROVIDER", "azure").strip().lower()
    relay_token = cfg.get("LING_RELAY_TOKEN", "").strip()
    keys = {
        "azure": "LING_AZURE_TRANSLATOR_KEY",
        "gemini": "LING_GEMINI_API_KEY",
        "openai": "LING_OPENAI_API_KEY",
    }
    if provider not in keys:
        raise RuntimeError(f"Unsupported translation provider: {provider}")
    key = cfg.get(keys[provider], "").strip()
    if (not relay_token or not key) and cfg.get("LING_TRANSLATE_PLACEHOLDER", "1").strip().lower() not in (
        "0",
        "false",
        "no",
    ):

        async def placeholder_healthz(_request: Request) -> JSONResponse:
            return JSONResponse(
                {
                    "ok": True,
                    "service": "lingtranslate",
                    "mode": "placeholder",
                    "configured": False,
                    "provider": provider,
                    "message": "LingYi translation API not configured yet.",
                },
                headers=NO_STORE,
            )

        async def placeholder_translate(_request: Request) -> JSONResponse:
            return JSONResponse(
                {
                    "ok": False,
                    "error": "translation_api_not_configured",
                    "mode": "placeholder",
                    "message": "LingYi translation API is in placeholder mode; configure translate.env and restart ling-translate.",
                },
                status_code=503,
                headers=NO_STORE,
            )

        return Starlette(
            routes=[
                Route("/healthz", placeholder_healthz, methods=["GET"]),
                Route("/v1/translate", placeholder_translate, methods=["POST"]),
            ]
        )

    if not relay_token:
        raise RuntimeError("LING_RELAY_TOKEN is required.")
    if not key:
        raise RuntimeError(f"{keys[provider]} is required for {provider}.")

    request_times: deque[float] = deque()
    relay = _Relay(provider, _make_adapter(provider, cfg, key), transport)

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette):
        try:
            yield
        finally:
            await relay.close()

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse(
            {"ok": True, "service": "ling-translate", "provider": provider, "configured": True},
            headers=NO_STORE,
        )

    async def translate(request: Request) -> JSONResponse:
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or not hmac.compare_digest(
            auth[7:].strip().encode(), relay_token.encode()
        ):
            return _failure(401, "unauthorized")

        now = time.monotonic()
        while request_times and now - request_times[0] > RATE_WINDOW_SECONDS:
            request_times.popleft()
        if len(request_times) >= RATE_MAX_REQUESTS:
            return _failure(429, "rate_limited")
        request_times.append(now)

        try:
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_REQUEST_BYTES:
                    return _failure(413, "payload_too_large")
                body.extend(chunk)
            payload = json.loads(body)
        except (ValueError, RecursionError, ClientDisconnect):
            return _failure(400, "invalid_json")

        if not isinstance(payload, dict):
            return _failure(400, "invalid_payload")
        text = payload.get("text")
        target = payload.get("target")
        source = payload.get("source", "")
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT_CHARS:
            return _failure(400, "invalid_text")
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            return _failure(400, "invalid_text")
        if not isinstance(target, str) or not TARGET_RE.fullmatch(target.strip()):
            return _failure(400, "invalid_target")
        source = source.strip() if isinstance(source, str) else ""
        if source.lower() == "auto":
            source = ""
        if source and not TARGET_RE.fullmatch(source):
            return _failure(400, "invalid_source")

        status, result = await relay.translate((text, target.strip(), source))
        if status != 200:
            return _failure(status, result)
        return JSONResponse({"translation": result}, headers=NO_STORE)

    return Starlette(
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/v1/translate", translate, methods=["POST"]),
        ],
        lifespan=lifespan,
    )
