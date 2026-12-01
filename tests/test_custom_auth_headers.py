"""自定义鉴权头（如 X-Auth-Ticket）进入会话头，Cookie/Host 不能混进去。Issue #88。"""
from __future__ import annotations

import unittest

from app.agents.auth_bootstrap import normalize_binding


class CustomAuthHeaderTests(unittest.TestCase):
    def test_named_header_from_field_and_raw(self):
        parsed = normalize_binding({
            "headers": "X-Auth-Ticket: ticket-1\nHost: evil.example",
            "raw": "X-Api-Key: key-2",
        })
        self.assertEqual(parsed["headers"]["X-Auth-Ticket"], "ticket-1")
        self.assertEqual(parsed["headers"]["X-Api-Key"], "key-2")
        self.assertNotIn("Host", parsed["headers"])
        self.assertIn("header", parsed["kinds"])

    def test_authorization_stays_separate(self):
        parsed = normalize_binding({"authorization": "abc"})
        self.assertTrue(parsed["headers"]["Authorization"].lower().startswith("bearer "))
        self.assertIn("bearer", parsed["kinds"])
        self.assertNotIn("header", parsed["kinds"])

    def test_cookie_line_is_not_a_custom_header(self):
        parsed = normalize_binding({"raw": "Cookie: JSESSIONID=abc"})
        self.assertIn("JSESSIONID", parsed["cookies"])
        self.assertNotIn("Cookie", parsed["headers"])
        self.assertNotIn("header", parsed["kinds"])


if __name__ == "__main__":
    unittest.main()
