import json, os, platform, subprocess, tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
def check():
    result = {"kind": "lingserver-v3-platform-probe", "architecture": platform.machine()}
    try:
        with tempfile.NamedTemporaryFile(dir="/data") as f:
            f.write(b"probe")
        result["data_writable"] = True
    except OSError:
        result["data_writable"] = False
    try:
        p = subprocess.run(["xvfb-run", "-a", "xdpyinfo"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
        result["xvfb"] = p.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        result["xvfb"] = False
    return result
RESULT = check()
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/", "/health"):
            self.send_error(404)
            return
        data = json.dumps(RESULT).encode()
        self.send_response(200 if all(RESULT[k] for k in ("data_writable", "xvfb")) else 503)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8765"))), Handler).serve_forever()
