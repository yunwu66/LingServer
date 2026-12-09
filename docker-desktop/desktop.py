import json
import os
import platform
import signal
import subprocess
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

os.umask(0o077)
data = Path("/data")
runtime = Path(tempfile.mkdtemp(prefix="ling-runtime-"))
os.environ["XDG_RUNTIME_DIR"] = str(runtime)
os.environ["XDG_SESSION_TYPE"] = "x11"
os.environ["XDG_CURRENT_DESKTOP"] = "XFCE"
os.environ["XAUTHORITY"] = str(runtime / "Xauthority")
persistent = False
try:
    for name in ("config", "local", "cache"):
        (data / name).mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=data) as f:
        f.write(b"probe")
    os.environ["XDG_CONFIG_HOME"] = str(data / "config")
    os.environ["XDG_DATA_HOME"] = str(data / "local")
    os.environ["XDG_CACHE_HOME"] = str(data / "cache")
    persistent = True
except OSError as e:
    print("Persistent directory unavailable:", e, flush=True)
subprocess.run(["xauth", "add", os.environ["DISPLAY"], ".", os.urandom(16).hex()], check=True)
x = subprocess.Popen(["Xvfb", os.environ["DISPLAY"], "-screen", "0", "1280x720x24", "-nolisten", "tcp", "-auth", os.environ["XAUTHORITY"]])
def test(args):
    try:
        return subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False
for _ in range(40):
    if test(["xdpyinfo"]):
        break
    if x.poll() is not None:
        raise RuntimeError("Xvfb exited")
    time.sleep(0.25)
else:
    raise RuntimeError("Xvfb not ready")
session = subprocess.Popen(["dbus-run-session", "--", "xfce4-session"])
def status():
    return {"kind": "lingserver-v3-desktop-foundation", "os": "Ubuntu 26.04", "architecture": platform.machine(), "data_writable": persistent, "xvfb": x.poll() is None and test(["xdpyinfo"]), "xfce_session": session.poll() is None, "window_manager": test(["xdotool", "getwindowfocus"]) and test(["xprop", "-root", "_NET_SUPPORTING_WM_CHECK"]), "panel": test(["pgrep", "-x", "xfce4-panel"])}
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/", "/health"):
            self.send_error(404)
            return
        result = status()
        payload = json.dumps(result).encode()
        self.send_response(200 if all(result[k] for k in ("data_writable", "xvfb", "xfce_session", "window_manager", "panel")) else 503)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
def stop(signum, frame):
    raise SystemExit(0)
signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
try:
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8765"))), Handler).serve_forever()
finally:
    for p in (session, x):
        if p.poll() is None:
            p.terminate()
    for p in (session, x):
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
