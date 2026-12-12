"""Dynamic media scheduler, SingleFlight download coalescer, storyboard deduplicator, and FFmpeg on-demand decoder."""
from __future__ import annotations

import asyncio
import io
import os
import shutil
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Awaitable, Callable

from PIL import Image


_LAST_CPU_SAMPLE: tuple[float, int] | None = None


def _read_system_pressure() -> tuple[float, float]:
    """Read container-accurate CPU cores in use (cgroup v2 cpu.stat) and available RAM (MiB)."""
    global _LAST_CPU_SAMPLE
    cpu_cores = 0.0
    avail_mb = 2048.0
    try:
        usage_usec = -1
        for line in Path("/sys/fs/cgroup/cpu.stat").read_text(encoding="utf-8").splitlines():
            if line.startswith("usage_usec "):
                usage_usec = int(line.split()[1])
                break
        now = time.monotonic()
        if usage_usec >= 0:
            if _LAST_CPU_SAMPLE is not None:
                prev_t, prev_u = _LAST_CPU_SAMPLE
                dt = now - prev_t
                if dt >= 0.05:
                    cpu_cores = max(0.0, (usage_usec - prev_u) / (dt * 1_000_000.0))
            _LAST_CPU_SAMPLE = (now, usage_usec)
    except Exception:
        pass
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                avail_mb = float(line.split()[1]) / 1024.0
                break
    except Exception:
        pass
    try:
        cur = int(Path("/sys/fs/cgroup/memory.current").read_text(encoding="utf-8").strip())
        mx_raw = Path("/sys/fs/cgroup/memory.max").read_text(encoding="utf-8").strip()
        if mx_raw.isdigit():
            cg_avail = max(0.0, (int(mx_raw) - cur) / (1024 * 1024))
            avail_mb = min(avail_mb, cg_avail)
    except Exception:
        pass
    return round(cpu_cores, 2), round(avail_mb, 1)


def find_ffmpeg_exe() -> str:
    """Locate bundled imageio-ffmpeg static binary or system ffmpeg."""
    try:
        import imageio_ffmpeg  # type: ignore

        exe = imageio_ffmpeg.get_ffmpeg_exe()
        if exe and Path(exe).is_file():
            return exe
    except Exception:
        pass
    return shutil.which("ffmpeg") or ""


class SingleFlight:
    """Coalesce concurrent downloads/fetches for the same key so identical resources are fetched only once."""

    def __init__(self):
        self._inflight: dict[str, asyncio.Task[Any]] = {}
        self._waiters: dict[asyncio.Task[Any], int] = {}
        self.coalesced_hits = 0

    async def do(self, key: str, coro_factory: Callable[[], Awaitable[Any]]) -> Any:
        task = self._inflight.get(key)
        if task is None or task.done():
            task = asyncio.create_task(coro_factory())
            self._inflight[key] = task
            self._waiters[task] = 0
        else:
            self.coalesced_hits += 1
        self._waiters[task] += 1
        try:
            # Cancellation belongs to the caller, even when it started the fetch.
            return await asyncio.shield(task)
        finally:
            self._waiters[task] -= 1
            if not self._waiters[task]:
                del self._waiters[task]
                if self._inflight.get(key) is task:
                    self._inflight.pop(key)
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                elif not task.cancelled():
                    task.exception()  # consume an error racing the last cancellation


class DynamicMediaScheduler:
    """Dynamic concurrency scheduler separating lightweight storyboard tasks from heavy FFmpeg decode tasks."""

    def __init__(self, *, max_media: int = 4, max_decode: int = 1):
        self.max_media = max(1, min(int(max_media or 4), 8))
        self.max_decode = max(1, min(int(max_decode or 1), 4))
        self._cond = asyncio.Condition()
        self.active_storyboard = 0
        self.active_decode = 0
        self.queued_storyboard = 0
        self.queued_decode = 0
        self.peak_total = 0
        self.total_jobs = 0
        self.cancelled_jobs = 0

    def update_limits(self, *, max_media: int, max_decode: int) -> None:
        self.max_media = max(1, min(int(max_media or 4), 8))
        self.max_decode = max(1, min(int(max_decode or 1), 4))

    def _effective_caps(self) -> tuple[int, int, float, float]:
        cpu_cores, avail_mb = _read_system_pressure()
        # Scale concurrency down gracefully under container CPU/memory pressure to protect LingServer & Translate
        eff_media = self.max_media
        eff_decode = self.max_decode
        if avail_mb < 350 or cpu_cores > 1.35:
            eff_media = min(eff_media, 1)
            eff_decode = 1
        elif avail_mb < 700 or cpu_cores > 1.05:
            eff_media = min(eff_media, 2)
            eff_decode = 1
        return max(1, eff_media), max(1, min(eff_decode, eff_media)), cpu_cores, avail_mb

    @asynccontextmanager
    async def slot(self, kind: str = "storyboard", *, wait_timeout: float = 30.0):
        is_decode = kind == "decode"
        deadline = time.monotonic() + max(2.0, float(wait_timeout))
        async with self._cond:
            if is_decode:
                self.queued_decode += 1
            else:
                self.queued_storyboard += 1
            try:
                while True:
                    eff_media, eff_decode, _l, _m = self._effective_caps()
                    total_active = self.active_storyboard + self.active_decode
                    can_enter = (
                        total_active < eff_media
                        and (not is_decode or self.active_decode < eff_decode)
                    )
                    if can_enter:
                        break
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError(f"媒体处理队列繁忙（{kind}），等待槽位超时。")
                    try:
                        await asyncio.wait_for(self._cond.wait(), timeout=min(0.5, rem))
                    except asyncio.TimeoutError:
                        continue
            except asyncio.CancelledError:
                self.cancelled_jobs += 1
                raise
            finally:
                if is_decode:
                    self.queued_decode = max(0, self.queued_decode - 1)
                else:
                    self.queued_storyboard = max(0, self.queued_storyboard - 1)

            if is_decode:
                self.active_decode += 1
            else:
                self.active_storyboard += 1
            self.total_jobs += 1
            cur_total = self.active_storyboard + self.active_decode
            if cur_total > self.peak_total:
                self.peak_total = cur_total

        try:
            yield
        except asyncio.CancelledError:
            self.cancelled_jobs += 1
            raise
        finally:
            async with self._cond:
                if is_decode:
                    self.active_decode = max(0, self.active_decode - 1)
                else:
                    self.active_storyboard = max(0, self.active_storyboard - 1)
                self._cond.notify_all()

    def status(self) -> dict[str, Any]:
        eff_media, eff_decode, load1, avail_mb = self._effective_caps()
        return {
            "configured_media_concurrency": self.max_media,
            "configured_decode_concurrency": self.max_decode,
            "effective_media_cap": eff_media,
            "effective_decode_cap": eff_decode,
            "active_storyboard": self.active_storyboard,
            "active_decode": self.active_decode,
            "queued_storyboard": self.queued_storyboard,
            "queued_decode": self.queued_decode,
            "peak_concurrent_media": self.peak_total,
            "total_media_jobs": self.total_jobs,
            "cancelled_media_jobs": self.cancelled_jobs,
            "container_cpu_cores_used": load1,
            "system_mem_available_mb": avail_mb,
            "ffmpeg_available": bool(find_ffmpeg_exe()),
        }


def plan_frame_timestamps(
    duration_sec: float,
    *,
    times: list[float] | None = None,
    count: int = 24,
    interval_sec: float = 0.0,
    start_sec: float = 0.0,
    end_sec: float | None = None,
    max_frames: int = 120,
) -> list[float]:
    """Plan deduplicated, ordered target timestamps within [start_sec, end_sec] up to max_frames."""
    dur = max(0.0, float(duration_sec or 0.0))
    cap = max(1, int(max_frames or 120))
    s0 = max(0.0, float(start_sec or 0.0))
    e0 = dur if end_sec is None else min(dur, max(s0, float(end_sec))) if dur > 0 else max(s0, float(end_sec))
    max_t = max(0.0, e0 - 0.1) if e0 > 0.2 else e0

    if times:
        raw = [round(min(max(0.0, float(t)), max_t if max_t > 0 else max(0.0, float(t))), 2) for t in times]
        seen: set[float] = set()
        out: list[float] = []
        for t in raw:
            if t not in seen:
                seen.add(t)
                out.append(t)
            if len(out) >= cap:
                break
        return out

    span = max(0.0, max_t - s0)
    if interval_sec and float(interval_sec) > 0:
        step = max(0.5, float(interval_sec))
        out = []
        cur = s0
        while cur <= max_t + 1e-6 and len(out) < cap:
            out.append(round(cur, 2))
            cur += step
        return out or [round(s0, 2)]

    n = max(1, min(int(count or 24), cap))
    if span <= 0.1:
        return [round(s0, 2)]
    if n == 1:
        return [round(s0 + span * 0.5, 2)]
    return [round(s0 + span * (i + 1) / (n + 1), 2) for i in range(n)]


def select_decode_stream_urls(download_data: dict[str, Any], *, target_width: int = 480) -> tuple[list[str], dict[str, Any]]:
    """Pick the lowest-bandwidth sufficient video stream and order bilivideo.com CDN mirrors ahead of Akamai."""
    if not isinstance(download_data, dict):
        raise RuntimeError("无法解析视频流地址。")
    dash = download_data.get("dash") or {}
    dash_videos = [v for v in (dash.get("video") or []) if isinstance(v, dict) and (v.get("baseUrl") or v.get("base_url"))]
    if dash_videos:
        def _sort_key(v: dict[str, Any]):
            w = int(v.get("width") or 0)
            bw = int(v.get("bandwidth") or 0)
            codecs = str(v.get("codecs") or "").lower()
            is_avc = 0 if (codecs.startswith("avc") or int(v.get("codecid") or 0) == 7) else 1
            meets_w = 0 if w >= min(target_width, 640) else 1
            return (meets_w, is_avc, bw)

        dash_videos.sort(key=_sort_key)
        best = dash_videos[0]
        raw_urls: list[str] = []
        for candidate in [best.get("baseUrl") or best.get("base_url"), *(best.get("backupUrl") or best.get("backup_url") or [])]:
            u = str(candidate or "").strip()
            if u and u not in raw_urls:
                raw_urls.append(u)
        # Prefer bilivideo.com / bilivideo.cn mirrors before akamaized.net (which often returns 403 on SG servers)
        raw_urls.sort(key=lambda u: 0 if "bilivideo." in u else (2 if "akamaized." in u else 1))
        return raw_urls, {
            "stream_type": "dash_video",
            "stream_width": best.get("width", 0),
            "stream_height": best.get("height", 0),
            "bandwidth_kbps": round(int(best.get("bandwidth") or 0) / 1000, 1),
            "codecs": best.get("codecs", ""),
            "mirrors": len(raw_urls),
        }

    durls = [d for d in (download_data.get("durl") or []) if isinstance(d, dict) and d.get("url")]
    if durls:
        raw_urls = [str(durls[0]["url"])] + [str(u) for u in (durls[0].get("backup_url") or []) if u]
        raw_urls.sort(key=lambda u: 0 if "bilivideo." in u else (2 if "akamaized." in u else 1))
        return raw_urls, {
            "stream_type": "durl",
            "size_mb": round(int(durls[0].get("size") or 0) / (1024 * 1024), 2),
            "mirrors": len(raw_urls),
        }
    raise RuntimeError("该视频未返回可用解码流地址（可能需要登录或受地区/大会员限制）。")


async def decode_single_frame_ffmpeg(
    stream_url: str,
    timestamp_sec: float,
    *,
    max_width: int = 480,
    quality: int = 72,
    threads: int = 1,
    timeout_sec: float = 12.0,
    proxy: str = "",
) -> tuple[bytes, int, int, int]:
    """Fast-seek HTTP Range decode a single frame with FFmpeg without downloading the full video."""
    ffmpeg = find_ffmpeg_exe()
    if not ffmpeg:
        raise RuntimeError("服务端未安装 FFmpeg，无法使用 decode 原视频抽帧模式。")

    mw = max(80, min(int(max_width or 480), 1280))
    q = max(30, min(int(quality or 72), 92))
    thr = max(1, min(int(threads or 1), 2))
    ts = max(0.0, float(timestamp_sec))

    ua = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    )
    vf = f"scale='min({mw},iw)':-2:flags=lanczos"
    cmd = [
        ffmpeg,
        "-hide_banner",
        "-loglevel", "error",
        "-nostdin",
        "-threads", str(thr),
        "-user_agent", ua,
        "-referer", "https://www.bilibili.com/",
        "-reconnect", "1",
        "-reconnect_streamed", "1",
        "-reconnect_delay_max", "2",
        "-ss", f"{ts:.2f}",
        "-i", stream_url,
        "-frames:v", "1",
        "-an",
        "-sn",
        "-vf", vf,
        "-f", "image2pipe",
        "-vcodec", "mjpeg",
        "-q:v", "3",
        "pipe:1",
    ]
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/tmp",
    }
    if proxy:
        env["http_proxy"] = proxy
        env["https_proxy"] = proxy

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=max(4.0, float(timeout_sec)))
    except (asyncio.TimeoutError, TimeoutError):
        try:
            proc.kill()
            await proc.wait()
        except Exception:
            pass
        raise TimeoutError(f"FFmpeg 解码 {ts:.1f}s 画面超时（>{timeout_sec:.0f}s）") from None
    except asyncio.CancelledError:
        try:
            proc.kill()
            await proc.wait()
        except Exception:
            pass
        raise

    if proc.returncode != 0 or not stdout:
        err_msg = (stderr or b"").decode("utf-8", errors="replace").strip()[:160]
        raise RuntimeError(f"FFmpeg 解码 {ts:.1f}s 失败（rc={proc.returncode}）: {err_msg or 'empty output'}")

    # Normalize JPEG quality and measure exact resolution
    img = Image.open(io.BytesIO(stdout)).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=q, optimize=True)
    jpg = buf.getvalue()
    # Estimate network range bytes pulled (~10x raw decoded frame for GOP keyframe seek, bounded sensibly)
    est_net_bytes = max(len(stdout) * 8, 96 * 1024)
    return jpg, img.width, img.height, est_net_bytes
