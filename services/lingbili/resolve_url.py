"""Hardened async Bilibili share-text and short-link (b23.tv) resolver for LingBili v2.

Origin: audited and hardened from development workspace `lingbili-extension/resolve_url.py`.
Security hardening:
- Strict official Bilibili domain allowlist (b23.tv, bili2233.cn, bilibili.com, www/m.bilibili.com)
- HTTPS-only network hops (http:// on approved hosts is upgraded to https:// before connecting)
- DNS IP validation rejecting loopback, private, link-local, multicast, and reserved addresses (SSRF guard)
- Non-blocking aiohttp requests with allow_redirects=False, 6s timeout, max 5 hops, zero cookies sent
- Strict input length cap (4096 chars), null-byte rejection, and graceful error handling
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from typing import Any
from urllib.parse import parse_qs, urljoin, urlsplit, urlunsplit

import aiohttp


BV_RE = re.compile(r"(?<![A-Za-z0-9])(BV[0-9A-Za-z]{10})(?![A-Za-z0-9])")
AV_RE = re.compile(r"(?<![A-Za-z0-9])av(\d{1,12})(?![A-Za-z0-9])", re.I)
URL_RE = re.compile(r"https?://[^\s<>\"'【】\[\]()（）]+", re.I)

SHORT_HOSTS = frozenset({"b23.tv", "bili2233.cn"})
VIDEO_HOSTS = frozenset({"www.bilibili.com", "m.bilibili.com", "bilibili.com"})
APPROVED_HOSTS = SHORT_HOSTS | VIDEO_HOSTS
TRAILING_PUNCT = ".,，。!！?？;；:：)）]】》\"'~"

# Standard Bilibili aid -> bvid conversion constants (XOR/base58)
_XOR_CODE = 23442827791579
_MAX_AID = 1 << 51
_ALPHABET = "FcwAPNKTMug3GV5Lj7EJnHpWsx4tb8haYeviqBz6rkCy12mUSDQX9RdoZf"
_ENCODE_MAP = (8, 7, 0, 5, 1, 3, 2, 4, 6)


def aid_to_bvid(aid: int) -> str:
    n = int(aid)
    if n <= 0:
        raise ValueError("Invalid av/aid number.")
    chars = ["B", "V", "1", "0", "0", "0", "0", "0", "0", "0", "0", "0"]
    tmp = (_MAX_AID | n) ^ _XOR_CODE
    for idx in _ENCODE_MAP:
        chars[idx + 3] = _ALPHABET[tmp % 58]
        tmp //= 58
    return "".join(chars)


def _normalize_approved_url(raw_url: str) -> tuple[str, Any]:
    cleaned = str(raw_url or "").strip().rstrip(TRAILING_PUNCT)
    if not cleaned or len(cleaned) > 2048 or any(c in cleaned for c in "\r\n\t\0"):
        raise ValueError("Invalid URL syntax.")
    p = urlsplit(cleaned)
    scheme = (p.scheme or "").lower()
    if scheme == "http":
        scheme = "https"
    if scheme != "https":
        raise ValueError("Only approved HTTPS Bilibili hosts are supported.")
    host = (p.hostname or "").lower().rstrip(".")
    if host not in APPROVED_HOSTS:
        raise ValueError(f"Host is outside approved Bilibili allowlist: {host or '(empty)'}")
    if p.username or p.password:
        raise ValueError("Credentials in URL are not allowed.")
    if p.port not in (None, 443):
        raise ValueError("Non-standard ports are not allowed.")
    if ".." in p.path.split("/"):
        raise ValueError("Path traversal segments are not allowed.")
    normalized = urlunsplit(("https", host, p.path or "/", p.query, ""))
    return normalized, urlsplit(normalized)


async def _verify_public_host(host: str) -> None:
    """Resolve DNS and reject any loopback, private, link-local, or reserved IP (SSRF defense)."""
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, 443, type=socket.SOCK_STREAM),
            timeout=3.0,
        )
    except Exception as err:
        raise ValueError(f"Failed to resolve host {host}: {type(err).__name__}") from None
    if not infos:
        raise ValueError(f"Host {host} returned no DNS records.")
    for _family, _type, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if not ip_obj.is_global or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved:
            raise ValueError(f"Resolved IP for {host} is not a public address.")


def _extract_page_and_time(query: str) -> dict[str, Any]:
    qs = parse_qs(query or "")
    extra: dict[str, Any] = {}
    if "p" in qs and qs["p"]:
        try:
            p_val = int(qs["p"][0])
            if 1 <= p_val <= 1000:
                extra["page"] = p_val
        except ValueError:
            pass
    if "t" in qs and qs["t"]:
        try:
            t_val = float(qs["t"][0])
            if 0.0 <= t_val <= 86400.0:
                extra["start_sec"] = round(t_val, 1)
        except ValueError:
            pass
    return extra


def _extract_id_from_parsed(parsed) -> tuple[str, dict[str, Any]] | None:
    bv_m = BV_RE.search(parsed.path)
    if bv_m:
        return bv_m.group(1), _extract_page_and_time(parsed.query)
    av_m = AV_RE.search(parsed.path)
    if av_m:
        aid = int(av_m.group(1))
        extra = _extract_page_and_time(parsed.query)
        extra["aid"] = aid
        return aid_to_bvid(aid), extra
    return None


async def resolve_bilibili_url(
    share_text: str,
    *,
    proxy: str = "",
    timeout_sec: float = 6.0,
    max_redirects: int = 5,
) -> dict[str, Any]:
    """Resolve a Bilibili share message, b23.tv short link, or full video URL into a canonical BV ID and URL."""
    if not isinstance(share_text, str) or not share_text.strip() or len(share_text) > 4096 or "\0" in share_text:
        raise ValueError("Invalid share_text: provide a non-empty string up to 4096 characters.")

    text = share_text.strip()

    # 1. Fast path: direct BV ID already present in text (also check if URL query has ?p= / ?t=)
    direct_bv = BV_RE.search(text)
    if direct_bv:
        bvid = direct_bv.group(1)
        extra: dict[str, Any] = {}
        for raw_u in URL_RE.findall(text):
            try:
                _norm, p = _normalize_approved_url(raw_u)
                if BV_RE.search(p.path):
                    extra = _extract_page_and_time(p.query)
                    break
            except ValueError:
                continue
        return {
            "ok": True,
            "bvid": bvid,
            "url": f"https://www.bilibili.com/video/{bvid}",
            "resolved_from": "direct",
            "redirects": 0,
            **extra,
        }

    # 2. Extract URL candidates and pick the first approved Bilibili URL
    candidates = URL_RE.findall(text)
    if not candidates:
        # Check bare av number without URL
        bare_av = AV_RE.search(text)
        if bare_av:
            aid = int(bare_av.group(1))
            bvid = aid_to_bvid(aid)
            return {
                "ok": True,
                "bvid": bvid,
                "aid": aid,
                "url": f"https://www.bilibili.com/video/{bvid}",
                "resolved_from": "aid",
                "redirects": 0,
            }
        raise ValueError("未在输入文本中找到 BV 号或有效的 B 站链接。")

    target_url = ""
    last_parse_err = ""
    for cand in candidates:
        try:
            target_url, _ = _normalize_approved_url(cand)
            break
        except ValueError as err:
            last_parse_err = str(err)
            continue
    if not target_url:
        raise ValueError(last_parse_err or "仅支持官方 B 站链接（b23.tv / bili2233.cn / bilibili.com）。")

    # 3. Follow redirects manually with host allowlist + DNS public-IP check on every hop
    cur_url = target_url
    redirects = 0
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml",
    }
    timeout = aiohttp.ClientTimeout(total=max(2.0, min(float(timeout_sec), 12.0)))

    async with aiohttp.ClientSession(timeout=timeout, cookie_jar=aiohttp.DummyCookieJar()) as sess:
        for _ in range(max_redirects + 1):
            norm_url, parsed = _normalize_approved_url(cur_url)
            host = (parsed.hostname or "").lower()

            if host in VIDEO_HOSTS:
                found = _extract_id_from_parsed(parsed)
                if found:
                    bvid, extra = found
                    return {
                        "ok": True,
                        "bvid": bvid,
                        "url": f"https://www.bilibili.com/video/{bvid}",
                        "resolved_from": target_url,
                        "redirects": redirects,
                        **extra,
                    }
                raise ValueError("链接已跳转至 B 站，但路径中未包含有效视频 BV/av 号（可能是专栏、直播、动态或失效链接）。")

            if host not in SHORT_HOSTS:
                raise ValueError(f"Host is not an approved short-link domain: {host}")

            # Verify DNS resolves strictly to public IP (unless an explicit proxy handles DNS)
            if not proxy:
                await _verify_public_host(host)

            try:
                async with sess.get(norm_url, headers=headers, allow_redirects=False, proxy=proxy or None) as resp:
                    status = resp.status
                    location = resp.headers.get("Location") or ""
                    if status in (301, 302, 303, 307, 308) and location:
                        next_url = urljoin(norm_url, location.strip())
                        # Validate redirect target immediately before next hop
                        cur_url, _ = _normalize_approved_url(next_url)
                        redirects += 1
                        continue
                    raise ValueError(f"短链接未能重定向至视频页（HTTP {status}）。")
            except ValueError:
                raise
            except (asyncio.TimeoutError, TimeoutError):
                raise ValueError("解析 B 站短链接超时，请稍后重试。") from None
            except aiohttp.ClientError as err:
                raise ValueError(f"解析 B 站短链接网络异常：{type(err).__name__}") from None

    raise ValueError("短链接重定向次数过多，已中止解析。")
