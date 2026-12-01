"""列表瘦身不带正文，全局 worker 登记不把已结束协程算进占用。PR #95。"""
from __future__ import annotations

import unittest
from datetime import datetime
from types import SimpleNamespace

from app.api.findings import _finding_dict
from app.orchestrator import _GLOBAL_WORKER_TASKS, _global_worker_slots_free, _worker_limit


def _finding():
    return SimpleNamespace(
        id="f1", task_id="t", target_id="x", vuln_type="idor", title="标题",
        severity_claimed="high", target_url="http://a.example", owner="",
        status="reviewed", created_at=datetime(2026, 1, 1),
        llm_model="", llm_base_url="", description="很长的正文",
        steps="步骤", poc="poc", raw_request="req", raw_response="resp",
        evidence="ev", affected_scope="", kill_chain=[], assistant_messages=[],
        self_check="",
    )


def _review():
    return SimpleNamespace(
        verdict="ignored", confidence="likely", severity_final="high", score=2,
        in_scope=True, is_duplicate=False, ignore_reasons=["不够实锤"],
        downgrade_reasons=["降"], reproduced=False, reviewer_notes="长备注",
        deepen_directive="再挖", user_status="pending", user_severity=None,
        user_notes="用户备注", user_edits={}, submitted=False,
    )


class ListSlimTests(unittest.TestCase):
    def test_slim_keeps_ignore_reason_and_drops_body(self):
        item = _finding_dict(_finding(), _review(), slim=True)
        self.assertNotIn("description", item)
        self.assertNotIn("poc", item)
        self.assertEqual(item["review"]["ignore_reasons"], ["不够实锤"])
        self.assertEqual(item["review"]["reviewer_notes"], "")

    def test_full_dict_keeps_body(self):
        item = _finding_dict(_finding(), _review())
        self.assertEqual(item["description"], "很长的正文")
        self.assertEqual(item["review"]["reviewer_notes"], "长备注")


class WorkerSlotTests(unittest.TestCase):
    def tearDown(self):
        _GLOBAL_WORKER_TASKS.clear()

    def test_finished_tasks_do_not_occupy_slots(self):
        class Done:
            def done(self):
                return True

        _GLOBAL_WORKER_TASKS.add(Done())
        self.assertEqual(_global_worker_slots_free(), _worker_limit())
        self.assertEqual(len(_GLOBAL_WORKER_TASKS), 0)

    def test_live_task_consumes_one_slot(self):
        class Live:
            def done(self):
                return False

        _GLOBAL_WORKER_TASKS.add(Live())
        self.assertEqual(_global_worker_slots_free(), _worker_limit() - 1)


if __name__ == "__main__":
    unittest.main()
