from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.orchestrator import TaskRunner
from app.schemas import Verdict


class DbLockClassificationTests(unittest.TestCase):
    def test_detects_sqlite_lock_errors_as_transient(self) -> None:
        samples = (
            "OperationalError: (sqlite3.OperationalError) database is locked",
            "sqlite3.OperationalError: database table is locked",
            "OperationalError: database schema is locked",
            "sqlite3.OperationalError: database is locked [SQL: UPDATE targets ...]",
        )
        for text in samples:
            self.assertTrue(TaskRunner._is_db_lock_error(text), text)
            self.assertTrue(TaskRunner._is_transient_worker_error(text), text)

    def test_non_lock_errors_keep_previous_classification(self) -> None:
        self.assertFalse(TaskRunner._is_db_lock_error("LLM 调用失败: timeout"))
        self.assertFalse(TaskRunner._is_transient_worker_error("ValueError: boom"))
        self.assertTrue(TaskRunner._is_transient_worker_error("LLM 调用失败: timeout"))
        self.assertFalse(TaskRunner._is_transient_worker_error("LLM 调用失败: API key invalid"))


class SqliteBusyTimeoutTests(unittest.TestCase):
    def _import_values(self, env_value: str | None = None) -> tuple[int, str]:
        env = dict(os.environ)
        env.pop("SQLITE_BUSY_TIMEOUT_MS", None)
        if env_value is not None:
            env["SQLITE_BUSY_TIMEOUT_MS"] = env_value
        tmp = tempfile.mkdtemp(prefix="ah-lock-test-")
        env["DB_PATH"] = str(Path(tmp) / "test.db")
        code = (
            "from app.db import session; "
            "print(session._BUSY_TIMEOUT_MS); "
            "print(session._CONNECT_PRAGMAS[0])"
        )
        out = subprocess.check_output(
            [sys.executable, "-c", code], cwd=str(ROOT), env=env, text=True,
        )
        lines = out.strip().splitlines()
        return int(lines[0]), lines[1]

    def test_default_busy_timeout_is_30_seconds(self) -> None:
        ms, pragma = self._import_values()
        self.assertEqual(ms, 30000)
        self.assertEqual(pragma, "PRAGMA busy_timeout=30000;")

    def test_env_override_controls_pragma(self) -> None:
        ms, pragma = self._import_values("12345")
        self.assertEqual(ms, 12345)
        self.assertEqual(pragma, "PRAGMA busy_timeout=12345;")

    def test_env_value_is_clamped_to_sane_minimum(self) -> None:
        ms, _ = self._import_values("50")
        self.assertEqual(ms, 1000)


class _SessionContext:
    def __init__(self, session) -> None:
        self.session = session

    async def __aenter__(self):
        return self.session

    async def __aexit__(self, exc_type, exc, tb) -> None:
        return None


class OrchestratorDbLockRequeueTests(unittest.IsolatedAsyncioTestCase):
    async def test_database_locked_requeues_instead_of_marking_dead(self) -> None:
        target = SimpleNamespace(
            assigned_worker="worker-1",
            url="https://example.invalid",
            host="example.invalid",
            source="manual",
            status="scanning",
            verdict="error",
            heartbeat_at=object(),
            last_error="",
            dead_reason="",
            retry_count=0,
        )
        session = SimpleNamespace(get=AsyncMock(return_value=target), commit=AsyncMock(), add=Mock())
        runner = TaskRunner("task-1")
        runner._harvest_intel = AsyncMock()
        runner._log = AsyncMock()

        with patch("app.orchestrator.SessionLocal", return_value=_SessionContext(session)):
            await runner._persist_worker_result("task-1", "target-1", {
                "verdict": Verdict.error.value,
                "findings": [],
                "error": "OperationalError: (sqlite3.OperationalError) database is locked",
            })

        self.assertEqual(target.status, "queued")
        self.assertEqual(target.verdict, "")
        self.assertEqual(target.assigned_worker, "")
        self.assertEqual(target.dead_reason, "")
        self.assertEqual(runner._transient_llm_requeue["target-1"], 1)

    async def test_real_failure_still_marks_dead(self) -> None:
        target = SimpleNamespace(
            assigned_worker="worker-1",
            url="https://example.invalid",
            host="example.invalid",
            source="manual",
            status="scanning",
            verdict="",
            heartbeat_at=object(),
            last_error="",
            dead_reason="",
            retry_count=0,
            deepen_context={},
        )
        session = SimpleNamespace(get=AsyncMock(return_value=target), commit=AsyncMock(), add=Mock())
        runner = TaskRunner("task-1")
        runner._harvest_intel = AsyncMock()
        runner._log = AsyncMock()

        with patch("app.orchestrator.SessionLocal", return_value=_SessionContext(session)):
            await runner._persist_worker_result("task-1", "target-1", {
                "verdict": Verdict.error.value,
                "findings": [],
                "error": "ValueError: unexpected payload",
            })

        self.assertEqual(target.status, "dead")
        self.assertEqual(target.verdict, "error")


if __name__ == "__main__":
    unittest.main()
