"""Unit and acceptance tests for LingServer v2 L2 (Controlled Ops) and L3 (Admin)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from ling_v2_ops import (
    AuditStore,
    AuthContext,
    L2L3ToolRouter,
    L2OpsService,
    L3AdminService,
    LogSource,
    OpsError,
    Role,
)


class TestL2L3Ops(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.logs_dir = self.root / "logs"
        self.logs_dir.mkdir()

        self.gw_log = self.logs_dir / "ling-gw.log"
        self.gw_log.write_text(
            "INFO startup ok\n"
            "DEBUG Authorization: Bearer super-secret-token-123\n"
            "WARN client_secret=topsecret_abc\n"
            "INFO ready on 127.0.0.1:18770\n",
            encoding="utf-8",
        )

        self.outside_file = self.root / "outside-secret.txt"
        self.outside_file.write_text("DO NOT LEAK", encoding="utf-8")
        self.escape_symlink = self.logs_dir / "escape.log"
        os.symlink(self.outside_file, self.escape_symlink)

        self.audit = AuditStore(self.root / "ops_audit.sqlite3")
        self.executed_cmds: list[list[str]] = []

        def fake_runner(cmd, _timeout):
            self.executed_cmds.append(list(cmd))
            if "status" in cmd:
                return (
                    0,
                    "ling-gw RUNNING pid 101, uptime 1:00:00\n"
                    "ling-ctrl RUNNING pid 102, uptime 1:00:00\n"
                    "ling-exec RUNNING pid 103, uptime 1:00:00\n",
                    "",
                )
            return 0, f"executed: {' '.join(cmd)}", ""

        def fake_health(target, _timeout):
            return {"ok": True, "http_status": 200, "target": target}

        self.l2 = L2OpsService(
            self.audit,
            log_sources={
                "ling-gw": LogSource("ling-gw", self.logs_dir, "ling-gw.log"),
                "escape": LogSource("escape", self.logs_dir, "escape.log"),
                "traversal": LogSource("traversal", self.logs_dir, "../outside-secret.txt"),
            },
            command_runner=fake_runner,
            health_checker=fake_health,
        )
        self.l3 = L3AdminService(
            self.audit,
            command_runner=fake_runner,
        )
        self.router = L2L3ToolRouter(self.l2, self.l3)

        self.anon = AuthContext(actor_id="", role=Role.L0_OBSERVE, authenticated=False)
        self.revoked = AuthContext(
            actor_id="u-revoked",
            role=Role.L2_OPS,
            authenticated=True,
            token_revoked=True,
        )
        self.l1_user = AuthContext(actor_id="u-l1", role=Role.L1_WORKSPACE)
        self.l2_user = AuthContext(actor_id="u-l2", role=Role.L2_OPS)
        self.l3_restart_only = AuthContext(
            actor_id="u-l3-a",
            role=Role.L3_ADMIN,
            l3_granted_actions=frozenset({"service.restart"}),
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_unauthenticated_and_revoked_return_401(self) -> None:
        with self.assertRaises(OpsError) as ctx1:
            self.router.dispatch(self.anon, "v2_ops_status")
        self.assertEqual(ctx1.exception.status_code, 401)

        with self.assertRaises(OpsError) as ctx2:
            self.router.dispatch(self.revoked, "v2_ops_status")
        self.assertEqual(ctx2.exception.status_code, 401)

    def test_l1_cannot_call_l2_returns_403(self) -> None:
        with self.assertRaises(OpsError) as ctx:
            self.router.dispatch(self.l1_user, "v2_ops_status")
        self.assertEqual(ctx.exception.status_code, 403)

    def test_l2_status_and_redacted_log_read(self) -> None:
        status = self.router.dispatch(
            self.l2_user,
            "v2_ops_status",
            {"services": ["ling-gw", "ling-ctrl"]},
        )
        self.assertTrue(status["ok"])
        self.assertIn("RUNNING", status["services"]["ling-gw"]["supervisor"])
        self.assertTrue(status["services"]["ling-gw"]["health"]["ok"])

        log_res = self.router.dispatch(
            self.l2_user,
            "v2_ops_read_log",
            {"source": "ling-gw", "lines": 10},
        )
        self.assertEqual(log_res["lines_returned"], 4)
        self.assertNotIn("super-secret-token-123", log_res["content"])
        self.assertNotIn("topsecret_abc", log_res["content"])
        self.assertIn("Bearer [REDACTED]", log_res["content"])
        self.assertIn("client_secret=[REDACTED]", log_res["content"])

    def test_redacts_quoted_fields_and_cookie_headers(self) -> None:
        from ling_v2_ops.l2_ops import redact_sensitive_text

        samples = (
            ('{"access_token": "example value with spaces"}', "example value with spaces"),
            ('client_secret="example escaped \\"quote\\" value"', 'example escaped'),
            ("password='example pass phrase'", "example pass phrase"),
            ("Cookie: SESSDATA=example-session; other=example-cookie", "example-cookie"),
            ("Set-Cookie: session=example-session; HttpOnly", "example-session"),
            ("Authorization: Basic ZXhhbXBsZTpwYXNz", "ZXhhbXBsZTpwYXNz"),
            ("SESSDATA=example-session; ready", "example-session"),
        )
        for sample, secret in samples:
            with self.subTest(sample=sample):
                result = redact_sensitive_text(sample)
                self.assertNotIn(secret, result)
                self.assertIn("[REDACTED]", result)
        self.assertEqual(redact_sensitive_text("INFO startup ok"), "INFO startup ok")

    def test_tail_discards_partial_line(self) -> None:
        payload = b"token=" + b"x" * 200 + b"\nINFO ready\n"
        self.gw_log.write_bytes(payload)
        self.assertEqual(self.l2._read_tail_bytes(self.gw_log, 40), "INFO ready\n")
        self.assertEqual(self.l2._read_tail_bytes(self.gw_log, len(b"INFO ready\n")), "INFO ready\n")
        self.gw_log.write_bytes(b"token=" + b"x" * 200)
        self.assertEqual(self.l2._read_tail_bytes(self.gw_log, 40), "")

    def test_l2_blocks_symlink_escape_and_path_traversal(self) -> None:
        with self.assertRaises(OpsError) as ctx1:
            self.router.dispatch(self.l2_user, "v2_ops_read_log", {"source": "escape"})
        self.assertEqual(ctx1.exception.status_code, 403)

        with self.assertRaises(OpsError) as ctx2:
            self.router.dispatch(self.l2_user, "v2_ops_read_log", {"source": "traversal"})
        self.assertEqual(ctx2.exception.status_code, 403)

    def test_l2_cannot_call_l3_returns_403(self) -> None:
        with self.assertRaises(OpsError) as ctx:
            self.router.dispatch(
                self.l2_user,
                "v2_admin_execute_action",
                {"action_id": "service.restart", "target": "ling-gw"},
            )
        self.assertEqual(ctx.exception.status_code, 403)

    def test_l3_per_action_authorization_enforced(self) -> None:
        # Caller only has 'service.restart', not 'caddy.reload'
        with self.assertRaises(OpsError) as ctx:
            self.router.dispatch(
                self.l3_restart_only,
                "v2_admin_execute_action",
                {"action_id": "caddy.reload", "target": "gateway"},
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "forbidden_action")

    def test_l3_direct_single_step_execution_succeeds(self) -> None:
        res = self.router.dispatch(
            self.l3_restart_only,
            "v2_admin_execute_action",
            {"action_id": "service.restart", "target": "ling-exec", "reason": "clear stuck worker"},
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["action_id"], "service.restart")
        self.assertEqual(res["target"], "ling-exec")
        self.assertEqual(res["exit_code"], 0)

    def test_l3_rejects_disallowed_target(self) -> None:
        with self.assertRaises(OpsError) as ctx:
            self.router.dispatch(
                self.l3_restart_only,
                "v2_admin_execute_action",
                {"action_id": "service.restart", "target": "shared-tunnel"},
            )
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.code, "invalid_target")

    def test_tool_annotations_match_real_side_effects(self) -> None:
        defs = {d["name"]: d["annotations"] for d in self.router.tool_definitions()}
        self.assertEqual(len(defs), 4)
        self.assertTrue(defs["v2_ops_status"]["readOnlyHint"])
        self.assertFalse(defs["v2_ops_status"]["destructiveHint"])
        self.assertTrue(defs["v2_ops_read_log"]["readOnlyHint"])
        self.assertFalse(defs["v2_ops_read_log"]["destructiveHint"])
        self.assertFalse(defs["v2_admin_execute_action"]["readOnlyHint"])
        self.assertTrue(defs["v2_admin_execute_action"]["destructiveHint"])

    def test_audit_trail_records_allow_and_deny(self) -> None:
        self.router.dispatch(self.l2_user, "v2_ops_status", {"services": ["ling-gw"]})
        with self.assertRaises(OpsError):
            self.router.dispatch(self.l1_user, "v2_ops_status")
        entries = self.audit.recent_audit(limit=10)
        outcomes = {e["outcome"] for e in entries}
        self.assertIn("allowed", outcomes)
        self.assertIn("denied", outcomes)


if __name__ == "__main__":
    unittest.main()
