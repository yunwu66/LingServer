"""Standalone LingBili share-link resolver. Register in LingBili's own MCP service."""
import re
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request
from urllib.error import HTTPError

BV = re.compile(r"(?<![A-Za-z0-9])BV[A-Za-z0-9]{10}(?![A-Za-z0-9])")
URL = re.compile(r"https?://[^\s<>【】]+", re.I)
HOSTS = {"b23.tv", "www.bilibili.com", "m.bilibili.com", "bilibili.com"}

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _parse(url):
    p = urlsplit(url)
    if p.scheme != "https" or p.hostname not in HOSTS or p.username or p.password or p.port not in (None, 443):
        raise ValueError("Only approved HTTPS Bilibili hosts are supported")
    return p

def bili_resolve_url(share_text: str) -> dict:
    """Return BV ID from a Bilibili share message or approved short link."""
    if not isinstance(share_text, str) or len(share_text) > 4096:
        raise ValueError("Invalid share text")
    match = BV.search(share_text)
    if match:
        return {"bvid": match.group(), "url": "https://www.bilibili.com/video/" + match.group()}
    candidates = URL.findall(share_text)
    if not candidates:
        raise ValueError("No BV ID or URL found")
    url = candidates[0].rstrip(".,，。!！)）]")
    opener = build_opener(NoRedirect())
    from urllib.parse import urljoin
    for _ in range(5):
        p = _parse(url)
        match = BV.search(p.path)
        if match and p.hostname != "b23.tv":
            return {"bvid": match.group(), "url": "https://www.bilibili.com/video/" + match.group()}
        if p.hostname != "b23.tv":
            raise ValueError("No BV ID in video URL")
        try:
            with opener.open(Request(url, headers={"User-Agent": "Mozilla/5.0", "Accept": "text/html"}), timeout=3):
                raise ValueError("Short link did not redirect")
        except HTTPError as exc:
            try:
                location = exc.headers.get("Location")
                if exc.code not in (301, 302, 303, 307, 308) or not location:
                    raise ValueError("Short link resolution failed") from None
                url = urljoin(url, location)
            finally:
                exc.close()
    raise ValueError("Too many redirects")
