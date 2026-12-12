"""Workspace verification, trust admission, and unified tiered backup operations.

Independent extension release management (ops_releases / ops_active_release) and redundant
full-SQLite copy backups have been removed in Phase 1 and replaced by TrustPolicy + BackupManager.
"""
from __future__ import annotations

from typing import Any

from backup_manager import BackupManager
from trust_policy import TrustPolicy, fingerprint_workspace_dir
from workspace import Workspace, checked_path


class Operations:
    def __init__(self, workspace: Workspace, *, backups: BackupManager | None = None, trust: TrustPolicy | None = None):
        self.workspace = workspace
        self.database = workspace.database
        self.backups = backups or BackupManager(self.database)
        self.trust = trust or TrustPolicy(self.database)

    def project_check(self, directory: str, *, actor: str = "admin", admit: bool = True) -> dict[str, Any]:
        """Run static syntax + secret scan + isolated py_compile and admit verified workspace project."""
        clean_dir = checked_path(directory) if directory else ""
        _, files = fingerprint_workspace_dir(self.database, clean_dir)
        target_key = f"workspace:{clean_dir or 'root'}"
        res = self.trust.verify_and_admit_files(
            target_key=target_key,
            target_type="workspace",
            files=files,
            actor=actor,
            admit_on_pass=admit,
        )
        return {"directory": clean_dir, "target_key": target_key, "checks": "syntax+secret+compile", **res}

    def list_backups(self, target: str = "") -> list[dict[str, Any]]:
        return self.backups.list_backups(target=target)

    def backup(self, actor: str, *, target: str = "workspace", directory: str = "", note: str = "", tier: str = "auto") -> dict[str, Any]:
        files = self.workspace.all_files(directory)
        return self.backups.create_backup(
            actor=actor,
            target=target,
            files=files,
            note=note,
            tier=tier,
        )

    def verify_backup(self, backup_id: str) -> dict[str, Any]:
        return self.backups.verify_backup(backup_id)

    def prepare_restore(self, actor: str, backup_id: str) -> dict[str, Any]:
        loaded = self.backups.load_backup(backup_id)
        return {
            "ok": True,
            "backup_id": loaded["backup_id"],
            "tier": loaded["tier"],
            "target": loaded["target"],
            "sha256": loaded["sha256"],
            "files_count": len(loaded["files"]),
            "next_step": "Call v2_snapshot_preview(backup_id=...) and v2_snapshot_restore(backup_id=..., workspace_sha256=...) to apply.",
        }
