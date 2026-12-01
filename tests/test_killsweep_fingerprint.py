"""本地 favicon hash 与通杀测绘的计数优先。"""
from __future__ import annotations

import codecs
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.agents.fingerprint_probe import fofa_icon_hash, format_probe, probe_target
from app.agents.killsweep import _SEARCH_BUDGET, _engine_search_sync


class IconHashTests(unittest.TestCase):
    def test_matches_fofa_mmh3_base64(self):
        # mmh3.hash(codecs.encode(b"hello", "base64"))
        self.assertEqual(fofa_icon_hash(b"hello"), 1155597304)

    def test_base64_keeps_newlines(self):
        encoded = codecs.encode(b"hello", "base64")
        self.assertIn(b"\n", encoded)
        self.assertEqual(fofa_icon_hash(b"hello"), fofa_icon_hash(b"hello"))


class ProbeFormatTests(unittest.TestCase):
    def test_format_includes_hash_and_priority(self):
        text = format_probe({"ok": True, "title": "房产系统", "icon_hash": -123, "marks": [], "cookies": []})
        self.assertIn('icon_hash："-123"', text)
        self.assertIn("icon_hash >", text)

    def test_format_failure_still_requires_count(self):
        text = format_probe({"ok": False, "error": "超时"})
        self.assertIn("count_only", text)

    def test_probe_refuses_loopback_without_connecting(self):
        result = probe_target("http://127.0.0.1/admin")
        self.assertFalse(result["ok"])
        self.assertIn("回环", result["error"])


class KillsweepSearchTests(unittest.TestCase):
    def test_count_only_uses_one_row_and_full_for_fofa(self):
        seen = {}

        def fake_search(engine, key, query, page=1, page_size=20, base_url=None, full=False):
            seen.update(engine=engine, page_size=page_size, full=full, query=query)
            return SimpleNamespace(size=9, fields=["host"], results=[["a.example"]])

        with patch("app.engines.sync.engine_search_sync", fake_search), patch(
            "app.engines.meter.record_engine_search"
        ):
            out = _engine_search_sync("fofa", "k", 'title="x"', count_only=True, full=True)
        self.assertEqual(seen["page_size"], 1)
        self.assertTrue(seen["full"])
        self.assertTrue(out["count_only"])
        self.assertEqual(out["size"], 9)
        self.assertEqual(out["sample"], [])

    def test_budget_stops_before_the_engine(self):
        calls = {"n": 0}

        def fake_search(*args, **kwargs):
            calls["n"] += 1
            return SimpleNamespace(size=1, fields=[], results=[])

        with patch("app.engines.sync.engine_search_sync", fake_search), patch(
            "app.engines.meter.record_engine_search"
        ):
            for used in range(_SEARCH_BUDGET):
                got = _engine_search_sync("fofa", "k", 'title="x"', calls_used=used)
                self.assertNotIn("error", got)
            blocked = _engine_search_sync("fofa", "k", 'title="x"', calls_used=_SEARCH_BUDGET)
        self.assertIn("上限", blocked["error"])
        self.assertEqual(calls["n"], _SEARCH_BUDGET)


if __name__ == "__main__":
    unittest.main()
