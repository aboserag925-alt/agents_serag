import asyncio
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import AsyncMock, patch

from maestro_engine import DeveloperAgent, MaestroOrchestrator, TestAgent, UXAgent, VerifierAgent

import security_gate
import task_store


class ApprovalGrantTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "approval-tests.db"
        self.db_patch = patch.object(task_store, "DB_PATH", self.db_path)
        self.db_patch.start()
        task_store.init_db()
        self.task = task_store.create_task(
            description="Please run rm -rf /tmp/unsafe",
            assigned_agent="maestro",
        )
        self.details = {
            "prompt": "Please run rm -rf /tmp/unsafe",
            "risk": "CRITICAL",
        }

    def tearDown(self):
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def create_approved_grant(self):
        blocked, approval_id = security_gate.check_permission_and_gate(
            task_id=self.task["task_id"],
            action_type="EXECUTE",
            actor="SecurityAgent",
            details=self.details,
        )
        self.assertFalse(blocked)
        self.assertTrue(approval_id)
        self.assertTrue(task_store.resolve_approval(approval_id, "APPROVED", "test-reviewer"))
        return approval_id

    def test_matching_approval_is_consumed_once(self):
        approval_id = self.create_approved_grant()

        allowed, next_approval = security_gate.check_permission_and_gate(
            task_id=self.task["task_id"],
            action_type="EXECUTE",
            actor="SecurityAgent",
            details=self.details,
            approval_id=approval_id,
        )
        self.assertTrue(allowed)
        self.assertIsNone(next_approval)

        replay_allowed, replay_id = security_gate.check_permission_and_gate(
            task_id=self.task["task_id"],
            action_type="EXECUTE",
            actor="SecurityAgent",
            details=self.details,
            approval_id=approval_id,
        )
        self.assertFalse(replay_allowed)
        self.assertEqual(replay_id, approval_id)

    def test_changed_payload_cannot_use_approval(self):
        approval_id = self.create_approved_grant()
        changed = {"prompt": "Please run rm -rf /tmp/other", "risk": "CRITICAL"}

        allowed, returned_id = security_gate.check_permission_and_gate(
            task_id=self.task["task_id"],
            action_type="EXECUTE",
            actor="SecurityAgent",
            details=changed,
            approval_id=approval_id,
        )
        self.assertFalse(allowed)
        self.assertEqual(returned_id, approval_id)

        original_allowed = task_store.consume_approval_grant(
            approval_id, self.task["task_id"], "EXECUTE", self.details
        )
        self.assertTrue(original_allowed)

    def test_other_task_cannot_use_approval(self):
        approval_id = self.create_approved_grant()
        other = task_store.create_task(
            description=self.task["description"],
            assigned_agent="maestro",
        )
        self.assertFalse(task_store.consume_approval_grant(
            approval_id, other["task_id"], "EXECUTE", self.details
        ))

    def test_invalid_approval_decision_is_rejected(self):
        approval_id = task_store.create_pending_approval(
            task_id=self.task["task_id"],
            action_type="EXECUTE",
            description="Sensitive task",
            risk_level="HIGH",
            requested_by="test",
            payload=self.details,
        )
        self.assertFalse(task_store.resolve_approval(
            approval_id, "MAYBE", "test-reviewer"
        ))
        self.assertEqual(task_store.get_approval(approval_id)["status"], "PENDING")

    def test_other_action_type_cannot_use_approval(self):
        approval_id = self.create_approved_grant()
        self.assertFalse(task_store.consume_approval_grant(
            approval_id, self.task["task_id"], "GIT_PUSH_PROD", self.details
        ))

    def test_concurrent_replay_consumes_exactly_once(self):
        approval_id = self.create_approved_grant()
        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(
                lambda _: task_store.consume_approval_grant(
                    approval_id, self.task["task_id"], "EXECUTE", self.details
                ),
                range(20),
            ))
        self.assertEqual(sum(results), 1)

    def test_maestro_resume_consumes_grant_and_does_not_reblock(self):
        async def scenario():
            task = task_store.create_task(
                description="Please run rm -rf /tmp/unsafe",
                assigned_agent="maestro",
            )

            with patch.object(
                DeveloperAgent, "execute",
                new=AsyncMock(return_value={
                    "agent": "developer", "status": "EXECUTED",
                    "returncode": 0, "output": "mocked execution", "artifacts": []
                })
            ) as developer, patch.object(
                UXAgent, "evaluate_ui",
                new=AsyncMock(return_value={"agent": "ux", "status": "UX_NOT_EVALUATED"})
            ), patch.object(
                TestAgent, "run_tests",
                new=AsyncMock(return_value={
                    "agent": "test", "status": "TESTS_PASSED",
                    "tests_run": 1, "returncode": 0, "failures": 0
                })
            ), patch.object(
                VerifierAgent, "verify",
                new=AsyncMock(return_value=(True, {
                    "agent": "verifier", "verdict": "VERIFIED_SUCCESS", "evidence": {}
                }))
            ):
                await MaestroOrchestrator.run_task_pipeline(task["task_id"])
                self.assertEqual(task_store.get_task(task["task_id"])["status"], "BLOCKED")
                pending = task_store.list_pending_approvals("PENDING")
                self.assertEqual(len(pending), 1)
                approval_id = pending[0]["approval_id"]

                self.assertTrue(task_store.resolve_approval(
                    approval_id, "APPROVED", "test-reviewer"
                ))
                resumed = await MaestroOrchestrator.resume_blocked_task(
                    task["task_id"], approval_id, "APPROVED"
                )
                self.assertTrue(resumed)
                final_task = task_store.get_task(task["task_id"])
                for _ in range(60):
                    if final_task["status"] in ("COMPLETE", "FAILED", "BLOCKED", "CANCELLED"):
                        break
                    await asyncio.sleep(0.05)
                    final_task = task_store.get_task(task["task_id"])
                approval = task_store.get_approval(approval_id)
                self.assertEqual(
                    final_task["status"],
                    "COMPLETE",
                    msg=f"task={final_task!r}; events={task_store.get_task_events(task['task_id'])!r}; approval={approval!r}",
                )
                self.assertIsNotNone(approval["consumed_at"])
                self.assertEqual(len(task_store.list_pending_approvals("PENDING")), 0)
                developer.assert_awaited_once()

        asyncio.run(scenario())

    def test_existing_database_schema_is_migrated(self):
        with task_store.get_connection() as conn:
            conn.execute("DROP TABLE pending_approvals")
            conn.execute("""
                CREATE TABLE pending_approvals (
                    approval_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    description TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    payload TEXT DEFAULT '{}',
                    status TEXT DEFAULT 'PENDING',
                    requested_by TEXT NOT NULL,
                    reviewed_by TEXT,
                    reviewed_at REAL,
                    rejection_reason TEXT,
                    created_at REAL NOT NULL
                )
            """)
            conn.commit()

        task_store.init_db()
        with task_store.get_connection() as conn:
            columns = {row["name"] for row in conn.execute(
                "PRAGMA table_info(pending_approvals)"
            ).fetchall()}
        self.assertIn("payload_hash", columns)
        self.assertIn("consumed_at", columns)


if __name__ == "__main__":
    unittest.main()
