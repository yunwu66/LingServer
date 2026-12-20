"""Internal-only authenticated client. Never uses proxies or redirects."""

import base64
import hashlib
import hmac
import http.client
import json
import secrets
import time
from pathlib import Path


def sign(key, data):
    return hmac.digest(key, data, "sha256").hex()


def read_key(path):
    p = Path(path)
    if not p.is_file() or p.is_symlink() or p.stat().st_mode & 0o077:
        raise PermissionError("private auth file required")
    key = bytes.fromhex(p.read_text().strip())
    if len(key) != 32:
        raise ValueError("key length")
    return key


class Client:
    def __init__(self, port, key):
        self.port, self.key = port, key

    def call(self, png, target):
        nonce = secrets.token_hex(16)
        body = json.dumps(
            dict(
                ts=int(time.time()),
                nonce=nonce,
                target=target,
                image=base64.b64encode(png).decode(),
            ),
            separators=(",", ":"),
        ).encode()
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=19)
        try:
            c.request(
                "POST",
                "/v1/locate",
                body,
                {
                    "X-Ling-MAC": sign(self.key, body),
                    "Content-Type": "application/json",
                },
            )
            r = c.getresponse()
            data = r.read(5000)
            if r.status != 200:
                raise RuntimeError("inference_unavailable_" + str(r.status))
            if not hmac.compare_digest(
                sign(self.key, nonce.encode() + data), r.getheader("X-Ling-MAC", "")
            ):
                raise PermissionError("reply")
            v = json.loads(data)
            if v["digest"] != hashlib.sha256(png).hexdigest():
                raise ValueError("image mismatch")
            return v
        finally:
            c.close()
