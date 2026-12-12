"""Offline tests for the real ASGI app, with a stub only at the HTTP provider boundary."""

import asyncio
import json
import os
from contextlib import asynccontextmanager

import httpx
import pytest

try:
    from services.lingtranslate import translate as t
except ModuleNotFoundError:
    from lingtranslate import translate as t

pytestmark = pytest.mark.asyncio
URL = "/v1/translate"
DATA = {"text": "hello", "target": "zh-CN"}
AZURE = [{"translations": [{"text": "你好"}]}]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    for name in list(os.environ):
        if name.startswith("LING_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("LING_TRANSLATE_ENV", str(tmp_path / "missing.env"))
    monkeypatch.setenv("LING_RELAY_TOKEN", "test")
    monkeypatch.setenv("LING_AZURE_TRANSLATOR_KEY", "azure")
    monkeypatch.setenv("LING_GEMINI_API_KEY", "gemini")


@asynccontextmanager
async def api(handler):
    app = t.build_app(transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://testserver",
            headers={"authorization": "Bearer test"},
        ) as client:
            yield client


async def test_placeholder(monkeypatch):
    monkeypatch.delenv("LING_RELAY_TOKEN")
    async with api(lambda r: pytest.fail()) as client:
        assert (await client.get("/healthz")).json()["configured"] is False
        assert (await client.post(URL, json=DATA)).status_code == 503
    monkeypatch.setenv("LING_TRANSLATE_PLACEHOLDER", "0")
    with pytest.raises(RuntimeError, match="LING_RELAY_TOKEN"):
        t.build_app()


async def test_azure_and_caching(monkeypatch):
    monkeypatch.setattr(t, "MAX_CACHE_ITEMS", 2)
    received = []

    def upstream(request):
        received.append(json.loads(request.content)[0]["Text"])
        assert request.url.params["to"] == "zh-Hans"
        assert request.headers["Ocp-Apim-Subscription-Key"] == "azure"
        assert "from" not in request.url.params
        return httpx.Response(200, json=AZURE)

    async with api(upstream) as client:
        assert (await client.get("/healthz")).json()["configured"]
        for idx, text in enumerate("abacb"):
            res = await client.post(URL, json={**DATA, "text": text, "source": "auto" if idx else ""})
            assert res.json() == {"translation": "你好"}
            assert res.headers["cache-control"] == "no-store"
    assert received == list("abcb")


async def test_gemini(monkeypatch):
    monkeypatch.setenv("LING_TRANSLATE_PROVIDER", "gemini")
    monkeypatch.setenv("LING_GEMINI_MODEL", "models/gemini-test")

    def upstream(request):
        assert request.url.path.endswith("/models/gemini-test:generateContent")
        assert request.headers["x-goog-api-key"] == "gemini"
        assert json.loads(request.content)["contents"][0]["parts"] == [{"text": "hello"}]
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "finishReason": "STOP",
                        "content": {
                            "parts": [{"text": "no", "thought": True}, {"text": "你"}, {"text": "好"}]
                        },
                    }
                ]
            },
        )

    async with api(upstream) as client:
        assert (await client.post(URL, json=DATA)).json() == {"translation": "你好"}


async def test_openai(monkeypatch):
    monkeypatch.setenv("LING_TRANSLATE_PROVIDER", "openai")
    monkeypatch.setenv("LING_OPENAI_MODEL", "org/model")
    monkeypatch.setenv("LING_OPENAI_API_KEY", "gateway")
    monkeypatch.setenv("LING_OPENAI_BASE_URL", "http://example.invalid")
    with pytest.raises(RuntimeError, match="HTTPS"):
        t.build_app()
    monkeypatch.setenv("LING_OPENAI_BASE_URL", "https://example.invalid/v1/")

    def upstream(request):
        assert request.url.path == "/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer gateway"
        payload = json.loads(request.content)
        assert payload["model"] == "org/model"
        assert payload["messages"][1] == {"role": "user", "content": "hello"}
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "你好"}, "finish_reason": "stop"}]}
        )

    async with api(upstream) as client:
        assert (await client.post(URL, json=DATA)).json() == {"translation": "你好"}


async def test_limits_and_errors(monkeypatch):
    async with api(lambda r: pytest.fail()) as client:
        assert (await client.post(URL, json=DATA, headers={"authorization": "Bearer bad"})).status_code == 401
        for payload, error in [
            ([], "invalid_payload"),
            ({**DATA, "source": "override input"}, "invalid_source"),
            ({**DATA, "target": "ab%cd"}, "invalid_target"),
            ({**DATA, "text": "a" * 10001}, "invalid_text"),
        ]:
            res = await client.post(URL, json=payload)
            assert res.status_code == 400 and res.json()["error"] == error
        assert (await client.post(URL, content=b'{"text":"\\ud800","target":"en"}')).status_code == 400
        assert (await client.post(URL, content=b"X" * (t.MAX_REQUEST_BYTES + 1))).status_code == 413
        monkeypatch.setattr(t, "RATE_MAX_REQUESTS", 1)
        assert (await client.post(URL, json=DATA)).json()["error"] == "rate_limited"


@pytest.mark.parametrize(
    ("provider", "response", "status"),
    [
        ("azure", httpx.Response(200, content=b"invalid"), 502),
        ("azure", httpx.Response(200, json=[None]), 502),
        ("azure", httpx.Response(200, content=b" " * t.MAX_RESPONSE_BYTES + json.dumps(AZURE).encode()), 502),
        ("azure", httpx.Response(429), 429),
        ("azure", httpx.ReadTimeout("not for caller"), 504),
        ("azure", httpx.ConnectError("not for caller"), 502),
        ("gemini", httpx.Response(200, json={"candidates": [None]}), 502),
        (
            "gemini",
            httpx.Response(
                200,
                json={
                    "candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": "cut"}]}}]
                },
            ),
            502,
        ),
    ],
)
async def test_failure_not_cached(provider, response, status, monkeypatch):
    monkeypatch.setenv("LING_TRANSLATE_PROVIDER", provider)
    requests = []

    def upstream(request):
        requests.append(request)
        if isinstance(response, Exception):
            raise response
        return response

    async with api(upstream) as client:
        for _ in range(2):
            res = await client.post(URL, json=DATA)
            assert res.status_code == status
            assert "not for caller" not in res.text
    assert len(requests) == 2


async def test_concurrent_capacity_and_cancellation(monkeypatch):
    monkeypatch.setattr(t, "MAX_IN_FLIGHT", 1)
    entered, release = asyncio.Event(), asyncio.Event()
    requests = []

    async def slow(request):
        requests.append(request)
        entered.set()
        await release.wait()
        return httpx.Response(200, json=AZURE)

    async with api(slow) as client:
        first = asyncio.create_task(client.post(URL, json=DATA))
        await asyncio.wait_for(entered.wait(), 1)
        others = [asyncio.create_task(client.post(URL, json=DATA)) for _ in range(19)]
        await asyncio.sleep(0)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        busy = await client.post(URL, json={**DATA, "text": "other"})
        assert busy.status_code == 503 and busy.json()["error"] == "relay_busy"
        release.set()
        responses = await asyncio.gather(*others)
        assert all(res.json() == {"translation": "你好"} for res in responses)
        assert len(requests) == 1
        assert (await client.post(URL, json={**DATA, "text": "other"})).status_code == 200
        assert len(requests) == 2


async def test_last_waiter_cancels_and_deadline(monkeypatch):
    entered, cancelled = asyncio.Event(), asyncio.Event()

    async def slow(request):
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    async with api(slow) as client:
        task = asyncio.create_task(client.post(URL, json=DATA))
        await asyncio.wait_for(entered.wait(), 1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert cancelled.is_set()
        cancelled.clear()
        monkeypatch.setattr(t, "UPSTREAM_TIMEOUT", 0.02)
        assert (await client.post(URL, json=DATA)).status_code == 504
        assert cancelled.is_set()
