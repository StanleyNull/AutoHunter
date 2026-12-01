"""容器内 /tmp 自动清理：按天数回收 + 总量上限兜底。"""
from __future__ import annotations

import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from app.config import worker_config
from app.tmp_cleanup import cleanup_tmp, get_tmp_stats

_DAY = 86400


class TmpCleanupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="ah-tmp-test-"))

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def _make(self, name: str, size: int, age_seconds: float) -> Path:
        p = self.root / name
        if name.endswith("/"):
            p.mkdir(parents=True, exist_ok=True)
            f = p / "payload.bin"
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            f = p
        f.write_bytes(b"x" * size)
        ts = time.time() - age_seconds
        os.utime(f, (ts, ts))
        try:
            os.utime(p, (ts, ts))
        except OSError:
            pass
        return p

    def test_deletes_entry_older_than_retention(self):
        self._make("old.apk", 1024, age_seconds=3 * _DAY)
        result = cleanup_tmp(retention_days=1, max_bytes=0, root=self.root)
        self.assertEqual(result["deleted_entries"], 1)
        self.assertGreater(result["freed_bytes"], 0)
        self.assertFalse((self.root / "old.apk").exists())

    def test_keeps_entry_within_retention(self):
        self._make("fresh.apk", 1024, age_seconds=2 * 3600)
        result = cleanup_tmp(retention_days=1, max_bytes=0, root=self.root)
        self.assertEqual(result["deleted_entries"], 0)
        self.assertTrue((self.root / "fresh.apk").exists())

    def test_keeps_entry_inside_min_idle_window_even_if_past_retention(self):
        self._make("downloading.apk", 1024, age_seconds=60)
        result = cleanup_tmp(retention_days=0, max_bytes=1, root=self.root)
        self.assertEqual(result["deleted_entries"], 0)
        self.assertEqual(result["skipped_recent"], 1)
        self.assertTrue((self.root / "downloading.apk").exists())

    def test_dry_run_does_not_delete(self):
        self._make("old.apk", 1024, age_seconds=3 * _DAY)
        result = cleanup_tmp(retention_days=1, max_bytes=0, dry_run=True, root=self.root)
        self.assertEqual(result["deleted_entries"], 1)
        self.assertTrue((self.root / "old.apk").exists())

    def test_size_cap_deletes_oldest_first(self):
        self._make("a_oldest.bin", 400, age_seconds=10 * 3600)
        self._make("b_middle.bin", 400, age_seconds=6 * 3600)
        self._make("c_newest.bin", 400, age_seconds=2 * 3600)
        result = cleanup_tmp(retention_days=7, max_bytes=500, root=self.root)
        self.assertGreaterEqual(result["deleted_entries"], 1)
        self.assertFalse((self.root / "a_oldest.bin").exists())
        self.assertLessEqual(result["size_after_bytes"], 500)

    def test_size_cap_noop_when_under_limit(self):
        self._make("a.bin", 100, age_seconds=10 * 3600)
        result = cleanup_tmp(retention_days=7, max_bytes=10 ** 9, root=self.root)
        self.assertEqual(result["deleted_entries"], 0)
        self.assertTrue((self.root / "a.bin").exists())

    def test_skips_protected_names(self):
        self._make("systemd-private-abc/tmp/x.bin", 512, age_seconds=5 * _DAY)
        top = self.root / "systemd-private-abc"
        old = time.time() - 5 * _DAY
        for path in [top, *top.rglob("*")]:
            os.utime(path, (old, old))
        result = cleanup_tmp(retention_days=1, max_bytes=0, root=self.root)
        self.assertEqual(result["deleted_entries"], 0)
        self.assertTrue(top.exists())

    def test_skips_symlinks(self):
        outside = Path(tempfile.mkdtemp(prefix="ah-outside-"))
        try:
            victim = outside / "keep.txt"
            victim.write_text("keep", encoding="utf-8")
            os.utime(victim, (time.time() - 5 * _DAY,) * 2)
            link = self.root / "link-to-outside"
            try:
                link.symlink_to(victim)
            except (OSError, NotImplementedError):
                self.skipTest("当前环境不支持创建符号链接")
            cleanup_tmp(retention_days=1, max_bytes=0, root=self.root)
            self.assertTrue(victim.exists(), "符号链接指向的外部文件不能被删")
        finally:
            shutil.rmtree(outside, ignore_errors=True)

    def test_disabled_when_both_limits_zero(self):
        self._make("old.apk", 1024, age_seconds=30 * _DAY)
        result = cleanup_tmp(retention_days=0, max_bytes=0, root=self.root)
        self.assertEqual(result["deleted_entries"], 0)
        self.assertEqual(result["reason"], "disabled")
        self.assertTrue((self.root / "old.apk").exists())

    def test_missing_root_is_handled(self):
        result = cleanup_tmp(
            retention_days=1,
            max_bytes=0,
            root=self.root / "does-not-exist",
        )
        self.assertEqual(result["deleted_entries"], 0)
        self.assertEqual(result["reason"], "no_tmp_root")

    def test_stats_counts_and_deletable(self):
        self._make("old.apk", 2048, age_seconds=3 * _DAY)
        self._make("fresh.apk", 1024, age_seconds=3600)
        old_days = worker_config.tmp_retention_days
        old_gb = worker_config.tmp_max_gb
        worker_config.tmp_retention_days = 1
        worker_config.tmp_max_gb = 0
        try:
            stats = get_tmp_stats(root=self.root)
        finally:
            worker_config.tmp_retention_days = old_days
            worker_config.tmp_max_gb = old_gb
        self.assertEqual(stats["entries"], 2)
        self.assertEqual(stats["total_size_bytes"], 3072)
        self.assertEqual(stats["deletable_entries"], 1)
        self.assertEqual(stats["deletable_size_bytes"], 2048)

    def test_auto_cleanup_enabled_when_only_size_cap(self):
        old_days = worker_config.tmp_retention_days
        old_gb = worker_config.tmp_max_gb
        worker_config.tmp_retention_days = 0
        worker_config.tmp_max_gb = 4
        try:
            stats = get_tmp_stats(root=self.root)
        finally:
            worker_config.tmp_retention_days = old_days
            worker_config.tmp_max_gb = old_gb
        self.assertTrue(stats["auto_cleanup_enabled"])

    def test_directory_entry_is_removed_recursively(self):
        self._make("jsdump/", 700, age_seconds=4 * _DAY)
        result = cleanup_tmp(retention_days=1, max_bytes=0, root=self.root)
        self.assertEqual(result["deleted_entries"], 1)
        self.assertFalse((self.root / "jsdump").exists())

    def test_top_level_entries_are_not_limited_by_interior_cap(self):
        for index in range(5):
            self._make(f"old-{index}.bin", 10, age_seconds=3 * _DAY)
        with patch("app.tmp_cleanup._SCAN_CAP", 2):
            result = cleanup_tmp(retention_days=1, max_bytes=0, root=self.root)
        self.assertEqual(result["deleted_entries"], 5)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_truncated_directory_uses_du_size_for_cap(self):
        bush = self.root / "bush"
        bush.mkdir()
        old = time.time() - 10 * 3600
        for name in ("a.bin", "b.bin", "c.bin"):
            path = bush / name
            path.write_bytes(b"x" * 50)
            os.utime(path, (old, old))
        os.utime(bush, (old, old))
        with patch("app.tmp_cleanup._SCAN_CAP", 1), patch(
            "app.tmp_cleanup._du_bytes", return_value=10_000
        ):
            result = cleanup_tmp(retention_days=7, max_bytes=1000, root=self.root)
        self.assertEqual(result["deleted_entries"], 1)
        self.assertFalse(bush.exists())
        self.assertLessEqual(result["size_after_bytes"], 1000)

    def test_keeps_work_root_inside_tmp(self):
        work = self.root / "autohunter-work"
        work.mkdir()
        payload = work / "evidence.txt"
        payload.write_bytes(b"keep")
        old = time.time() - 5 * _DAY
        os.utime(payload, (old, old))
        os.utime(work, (old, old))
        previous = worker_config.work_root
        worker_config.work_root = str(work)
        try:
            result = cleanup_tmp(retention_days=1, max_bytes=0, root=self.root)
        finally:
            worker_config.work_root = previous
        self.assertEqual(result["deleted_entries"], 0)
        self.assertTrue(payload.exists())


if __name__ == "__main__":
    unittest.main()
