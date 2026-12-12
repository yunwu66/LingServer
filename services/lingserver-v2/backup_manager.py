"""Lightweight tiered backup, rollback, secret guard, and automatic cleanup engine.

Replaces independent database version management systems (workspace history, 12-slot JSON
snapshots, ops_releases, svc_draft_history, svc_releases, and duplicate per-service backups)
with a unified two-tier strategy:
- Small changes (default: <= 3 changed files and <= 64 KiB): deduplicated gzip local backup
  on server + fast local rollback.
- Large source changes (> 3 files or > 64 KiB, or explicit tier='github'): sanitized sync
  and commit/push to the private GitHub repository + remote commit rollback.
- Hard secret blocker guarantees OAuth databases, tokens, .env, and keys never enter Git.
- Automatic retention cleanup bounds disk usage by count, age (7 days), and total size (50 MiB).
"""
from __future__ import annotations

import fcntl
import gzip
import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from control import audit_event
from trust_policy import CREDENTIAL_FILENAME_MARKERS, SECRET_CONTENT_PATTERNS, is_credential_path
from workspace import transaction


SMALL_MAX_FILES = int(os.environ.get("LING_BACKUP_SMALL_MAX_FILES", "3") or 3)
SMALL_MAX_BYTES = int(os.environ.get("LING_BACKUP_SMALL_MAX_BYTES", str(64 * 1024)) or (64 * 1024))
LOCAL_RETENTION_DAYS = int(os.environ.get("LING_BACKUP_RETENTION_DAYS", "7") or 7)
LOCAL_MAX_PER_TARGET = int(os.environ.get("LING_BACKUP_MAX_PER_TARGET", "5") or 5)
LOCAL_MAX_TOTAL_BYTES = int(os.environ.get("LING_BACKUP_MAX_TOTAL_BYTES", str(50 * 1024 * 1024)) or (50 * 1024 * 1024))
DEFAULT_GIT_REPO = Path(os.environ.get("LING_GITHUB_BACKUP_REPO", "/opt/lingserver-v2/state/github-backup-repo"))

_SAFE_TARGET = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_SAFE_BACKUP_ID = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,95}$")
_FORBIDDEN_GIT_PATH_PARTS = frozenset({
    "state", "venv", ".venv", "cache", "browsers", "browser-profile", "home", "runtime", "log", "logs", "__pycache__",
})


def _sanitize_target(target: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]+", "_", str(target or "").strip()).strip("_.")
    if not clean or not _SAFE_TARGET.fullmatch(clean):
        raise ValueError(f"Invalid backup target name: {target}")
    return clean


def _bundle_sha256(files: dict[str, str]) -> str:
    h = hashlib.sha256()
    for rel in sorted(files):
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(files[rel].encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()


def _is_git_safe_file(rel_path: str, content: str) -> tuple[bool, str]:
    """Strictly block OAuth DBs, .env files, tokens, keys, or secrets from entering Git."""
    parts = [p.lower() for p in Path(rel_path).parts]
    if any(p in _FORBIDDEN_GIT_PATH_PARTS for p in parts):
        return False, "forbidden_runtime_directory"
    base = Path(rel_path).name.lower()
    if base in CREDENTIAL_FILENAME_MARKERS or any(
        base.endswith(ext) for ext in (".env", ".sqlite", ".sqlite3", ".db", ".key", ".pem", ".p12", ".pfx", ".bak")
    ):
        return False, "forbidden_credential_or_db_file"
    if any(tok in base for tok in ("credential", "secret", "token", "passwd", "shadow")):
        return False, "forbidden_secret_filename"
    for pat in SECRET_CONTENT_PATTERNS:
        if pat.search(content):
            return False, "embedded_secret_detected"
    return True, ""


def choose_tier(
    changed_files_count: int,
    changed_bytes: int,
    *,
    requested_tier: str = "auto",
) -> str:
    tier = (requested_tier or "auto").strip().lower()
    if tier in {"local", "small"}:
        return "local"
    if tier in {"github", "remote", "large"}:
        return "github"
    if changed_files_count <= SMALL_MAX_FILES and changed_bytes <= SMALL_MAX_BYTES:
        return "local"
    return "github"


class BackupManager:
    """Unified tiered backup & rollback manager (local small backups + private GitHub large backups)."""

    def __init__(self, database: Path, *, local_root: Path | None = None, git_repo: Path | None = None):
        self.database = database
        self.local_root = local_root or (database.parent / "local-backups")
        self.git_repo = git_repo or DEFAULT_GIT_REPO

    def _target_dir(self, target: str) -> Path:
        t = _sanitize_target(target)
        d = self.local_root / t
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        return d

    def _lock_file(self) -> Path:
        self.local_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        return self.local_root / ".backup.lock"

    def create_backup(
        self,
        *,
        actor: str,
        target: str,
        files: dict[str, str],
        changed_files: list[str] | None = None,
        changed_bytes: int | None = None,
        note: str = "",
        tier: str = "auto",
    ) -> dict[str, Any]:
        """Back up a file tree using automatic size-based tiering (small->local, large->GitHub)."""
        safe_target = _sanitize_target(target)
        chg_count = len(changed_files) if changed_files is not None else len(files)
        chg_bytes = (
            int(changed_bytes)
            if changed_bytes is not None
            else sum(len(v.encode("utf-8")) for v in files.values())
        )
        selected_tier = choose_tier(chg_count, chg_bytes, requested_tier=tier)

        if selected_tier == "github":
            gh_res = self._backup_github(actor=actor, target=safe_target, files=files, note=note)
            if gh_res.get("ok"):
                self.cleanup_local()
                return gh_res
            # Graceful fallback to local compressed backup if GitHub is temporarily unreachable,
            # so fault recovery never breaks while clearly reporting the fallback reason.
            local_res = self._backup_local(
                actor=actor,
                target=safe_target,
                files=files,
                note=f"{note} [github_fallback:{gh_res.get('error', 'unavailable')}]".strip(),
            )
            local_res["requested_tier"] = "github"
            local_res["github_fallback_reason"] = gh_res.get("error", "unavailable")
            return local_res

        return self._backup_local(actor=actor, target=safe_target, files=files, note=note)

    def _backup_local(
        self,
        *,
        actor: str,
        target: str,
        files: dict[str, str],
        note: str = "",
    ) -> dict[str, Any]:
        digest = _bundle_sha256(files)
        tdir = self._target_dir(target)
        now = int(time.time())
        ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime(now))

        with self._lock_file().open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            # Content deduplication: skip creating duplicate identical snapshot for same target
            for existing in sorted(tdir.glob("*.json.gz"), key=lambda p: p.stat().st_mtime, reverse=True):
                if f"-{digest[:12]}.json.gz" in existing.name:
                    os.utime(existing, (now, now))
                    return {
                        "ok": True,
                        "tier": "local",
                        "deduplicated": True,
                        "target": target,
                        "backup_id": f"local:{target}/{existing.name}",
                        "sha256": digest,
                        "bytes": existing.stat().st_size,
                        "files_count": len(files),
                    }

            payload = {
                "target": target,
                "sha256": digest,
                "created_at": now,
                "actor": actor,
                "note": note[:200],
                "files": files,
            }
            raw = gzip.compress(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), compresslevel=6)
            fname = f"bk-{ts}-{digest[:12]}.json.gz"
            fpath = tdir / fname
            tmp_path = tdir / f".{fname}.tmp"
            try:
                tmp_path.write_bytes(raw)
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, fpath)
            finally:
                tmp_path.unlink(missing_ok=True)

            pruned = self._cleanup_local_unlocked(now=now)
            with transaction(self.database, write=True) as db:
                audit_event(db, actor, f"backup.local:{target}", f"{fname}:{digest[:12]}")

        return {
            "ok": True,
            "tier": "local",
            "deduplicated": False,
            "target": target,
            "backup_id": f"local:{target}/{fname}",
            "sha256": digest,
            "bytes": len(raw),
            "files_count": len(files),
            "pruned": pruned,
        }

    def _backup_github(
        self,
        *,
        actor: str,
        target: str,
        files: dict[str, str],
        note: str = "",
    ) -> dict[str, Any]:
        if not (self.git_repo / ".git").is_dir():
            return {"ok": False, "tier": "github", "error": f"Git backup repository not initialized at {self.git_repo}"}

        # Hard secret gate before touching git working tree
        blocked = []
        sanitized: dict[str, str] = {}
        for rel, content in sorted(files.items()):
            safe, reason = _is_git_safe_file(rel, content)
            if not safe:
                blocked.append({"path": rel, "reason": reason})
            else:
                sanitized[rel] = content
        if blocked:
            return {
                "ok": False,
                "tier": "github",
                "error": "Blocked sensitive/credential files from GitHub backup.",
                "blocked": blocked,
            }

        digest = _bundle_sha256(sanitized)
        subdir = self.git_repo / "backups" / target
        subdir.mkdir(parents=True, exist_ok=True)

        # Sync sanitized files cleanly into backups/<target>/
        existing_rels = set()
        for dirpath, dirnames, filenames in os.walk(subdir):
            dirnames[:] = [d for d in dirnames if d != ".git"]
            for fn in filenames:
                existing_rels.add((Path(dirpath) / fn).relative_to(subdir).as_posix())
        for rel, content in sanitized.items():
            dst = subdir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(content, encoding="utf-8")
        for stale in existing_rels - set(sanitized):
            (subdir / stale).unlink(missing_ok=True)

        def _git(*args: str, timeout: int = 25) -> subprocess.CompletedProcess:
            return subprocess.run(
                ["git", "-C", str(self.git_repo), *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
            )

        # Explicitly stage only sanitized paths (handles repos whose .gitignore ignores backups/)
        # and stage deletions cleanly.
        add_paths = [f"backups/{target}/{rel}" for rel in sorted(sanitized)]
        if add_paths:
            add_res = _git("add", "-f", "--", *add_paths)
            if add_res.returncode != 0:
                return {"ok": False, "tier": "github", "error": f"git add failed: {add_res.stderr.strip()[:200]}"}
        upd_res = _git("add", "-u", f"backups/{target}")
        if upd_res.returncode != 0:
            return {"ok": False, "tier": "github", "error": f"git add -u failed: {upd_res.stderr.strip()[:200]}"}

        diff_res = _git("diff", "--cached", "--quiet")
        if diff_res.returncode == 0:
            rev = _git("rev-parse", "--short=12", "HEAD").stdout.strip()
            return {
                "ok": True,
                "tier": "github",
                "deduplicated": True,
                "target": target,
                "backup_id": f"git:{target}@{rev}",
                "commit": rev,
                "sha256": digest,
                "files_count": len(sanitized),
            }

        msg = f"backup({target}): {note[:80] if note else 'source snapshot'} [{digest[:12]}]"
        commit_res = _git("commit", "-m", msg)
        if commit_res.returncode != 0:
            return {"ok": False, "tier": "github", "error": f"git commit failed: {commit_res.stderr.strip()[:200]}"}

        rev = _git("rev-parse", "--short=12", "HEAD").stdout.strip()
        push_res = _git("push", "origin", "HEAD", timeout=40)
        pushed = push_res.returncode == 0
        with transaction(self.database, write=True) as db:
            audit_event(db, actor, f"backup.github:{target}", f"{rev}:pushed={pushed}")

        return {
            "ok": True,
            "tier": "github",
            "deduplicated": False,
            "pushed": pushed,
            "push_warning": "" if pushed else push_res.stderr.strip()[:200],
            "target": target,
            "backup_id": f"git:{target}@{rev}",
            "commit": rev,
            "sha256": digest,
            "files_count": len(sanitized),
        }

    def list_backups(self, target: str = "") -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        targets = [_sanitize_target(target)] if target else []
        if self.local_root.is_dir():
            dirs = [self.local_root / t for t in targets] if targets else [d for d in sorted(self.local_root.iterdir()) if d.is_dir()]
            for d in dirs:
                if not d.is_dir():
                    continue
                tname = d.name
                for p in sorted(d.glob("bk-*.json.gz"), key=lambda f: f.stat().st_mtime, reverse=True):
                    if p.is_symlink() or not p.is_file():
                        continue
                    results.append({
                        "backup_id": f"local:{tname}/{p.name}",
                        "tier": "local",
                        "target": tname,
                        "bytes": p.stat().st_size,
                        "created": int(p.stat().st_mtime),
                    })
        if (self.git_repo / ".git").is_dir():
            pathspec = [f"backups/{targets[0]}"] if targets else ["backups"]
            log_res = subprocess.run(
                ["git", "-C", str(self.git_repo), "log", "-n", "15", "--format=%h|%ct|%s", "--", *pathspec],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if log_res.returncode == 0:
                for line in log_res.stdout.splitlines():
                    parts = line.split("|", 2)
                    if len(parts) != 3:
                        continue
                    sha, ts_str, subj = parts
                    t_label = targets[0] if targets else "all"
                    results.append({
                        "backup_id": f"git:{t_label}@{sha}",
                        "tier": "github",
                        "target": t_label,
                        "commit": sha,
                        "created": int(ts_str) if ts_str.isdigit() else 0,
                        "note": subj[:120],
                    })
        results.sort(key=lambda item: item.get("created", 0), reverse=True)
        return results

    def load_backup(self, backup_id: str, *, target_override: str = "") -> dict[str, Any]:
        """Load and verify a local or GitHub backup for rollback/restore."""
        bid = str(backup_id or "").strip()
        if not bid or not _SAFE_BACKUP_ID.fullmatch(bid):
            raise ValueError(f"Invalid backup_id: {backup_id}")

        if bid.startswith("local:"):
            rest = bid[len("local:"):]
            tname, sep, fname = rest.partition("/")
            if not sep or "/" in fname or not fname.endswith(".json.gz"):
                raise ValueError("Invalid local backup_id format.")
            tname = _sanitize_target(tname)
            fpath = self.local_root / tname / fname
            if fpath.is_symlink() or not fpath.is_file():
                raise ValueError(f"Local backup not found: {bid}")
            payload = json.loads(gzip.decompress(fpath.read_bytes()).decode("utf-8"))
            files = payload.get("files") or {}
            actual_sha = _bundle_sha256(files)
            if payload.get("sha256") != actual_sha:
                raise ValueError("Local backup checksum verification failed.")
            return {
                "ok": True,
                "tier": "local",
                "backup_id": bid,
                "target": tname,
                "sha256": actual_sha,
                "files": files,
                "created": payload.get("created_at", 0),
                "note": payload.get("note", ""),
            }

        if bid.startswith("git:"):
            rest = bid[len("git:"):]
            tname, sep, rev = rest.partition("@")
            if not sep or not re.fullmatch(r"[0-9a-fA-F]{7,40}", rev):
                raise ValueError("Invalid GitHub backup_id format (expected git:<target>@<commit>).")
            tname = _sanitize_target(target_override or tname)
            if not (self.git_repo / ".git").is_dir():
                raise ValueError("GitHub backup repository is not available.")
            # Fetch latest from origin if commit not yet local
            has_rev = subprocess.run(
                ["git", "-C", str(self.git_repo), "cat-file", "-e", f"{rev}^{{commit}}"],
                capture_output=True,
                timeout=10,
                check=False,
            )
            if has_rev.returncode != 0:
                subprocess.run(
                    ["git", "-C", str(self.git_repo), "fetch", "origin"],
                    capture_output=True,
                    timeout=30,
                    check=False,
                    env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
                )
            prefix = f"backups/{tname}/"
            ls_res = subprocess.run(
                ["git", "-C", str(self.git_repo), "ls-tree", "-r", "--name-only", rev, f"backups/{tname}"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if ls_res.returncode != 0 or not ls_res.stdout.strip():
                raise ValueError(f"GitHub backup tree backups/{tname} not found at commit {rev}.")
            files: dict[str, str] = {}
            for git_path in ls_res.stdout.splitlines():
                if not git_path.startswith(prefix):
                    continue
                rel = git_path[len(prefix):]
                show = subprocess.run(
                    ["git", "-C", str(self.git_repo), "show", f"{rev}:{git_path}"],
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                if show.returncode != 0:
                    raise ValueError(f"Failed reading {git_path} from commit {rev}.")
                files[rel] = show.stdout.decode("utf-8")
            return {
                "ok": True,
                "tier": "github",
                "backup_id": bid,
                "target": tname,
                "commit": rev,
                "sha256": _bundle_sha256(files),
                "files": files,
            }

        raise ValueError("backup_id must start with 'local:' or 'git:'.")

    def verify_backup(self, backup_id: str) -> dict[str, Any]:
        loaded = self.load_backup(backup_id)
        return {
            "ok": True,
            "backup_id": loaded["backup_id"],
            "tier": loaded["tier"],
            "target": loaded["target"],
            "sha256": loaded["sha256"],
            "files_count": len(loaded["files"]),
        }

    def cleanup_local(self) -> dict[str, int]:
        if not self.local_root.is_dir():
            return {"removed_files": 0, "freed_bytes": 0}
        with self._lock_file().open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return self._cleanup_local_unlocked(now=int(time.time()))

    def _cleanup_local_unlocked(self, *, now: int) -> dict[str, int]:
        removed = 0
        freed = 0
        cutoff = now - LOCAL_RETENTION_DAYS * 86400
        all_files: list[tuple[float, int, Path]] = []

        for tdir in sorted(self.local_root.iterdir()):
            if not tdir.is_dir():
                continue
            entries = sorted(
                (p for p in tdir.glob("bk-*.json.gz") if p.is_file() and not p.is_symlink()),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            for idx, p in enumerate(entries):
                st = p.stat()
                # Always keep the newest 1 backup per target; prune beyond count or age
                if idx >= 1 and (idx >= LOCAL_MAX_PER_TARGET or st.st_mtime < cutoff):
                    p.unlink(missing_ok=True)
                    removed += 1
                    freed += st.st_size
                else:
                    all_files.append((st.st_mtime, st.st_size, p))

        # Global disk quota cap (keep newest across targets)
        total = sum(sz for _, sz, _ in all_files)
        if total > LOCAL_MAX_TOTAL_BYTES:
            all_files.sort(key=lambda item: item[0])  # oldest first
            for _, sz, p in all_files:
                if total <= LOCAL_MAX_TOTAL_BYTES:
                    break
                p.unlink(missing_ok=True)
                total -= sz
                removed += 1
                freed += sz

        return {"removed_files": removed, "freed_bytes": freed}
