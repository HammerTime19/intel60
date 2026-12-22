"""Who gets alerted when a card readers already had gets worse. Nothing is sent: the network calls are replaced."""

import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
sys.modules.setdefault("pywebpush", types.SimpleNamespace(WebPushException=Exception, webpush=None))  # the update job doesn't install it
import push

CARD = {"id": "c1", "headline": "SMA flaw", "summary": "S", "severity": "critical", "published": "2026-12-22T10:00:00Z", "added": "2026-12-18T10:00:00Z",
        "cve_info": {"CVE-2026-1": {"kev": True, "vendor": "SonicWall", "products": [{"name": "SMA1000"}]}}}


class Updates(unittest.TestCase):
    def alerts(self, change, types_, vendors=()):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "cards.json"
            path.write_text(json.dumps({"cards": [CARD]}), encoding="utf-8")
            env = {"PUSH_UPDATES": f"c1:{change}", "PUSH_IDS": "", "PUSH_ADMIN_TOKEN": "x", "VAPID_PRIVATE_KEY": "x"}
            sent = []
            with mock.patch.dict(os.environ, env), mock.patch.multiple(
                    push, CARDS_PATH=path, PUSH_API="x", log=lambda m: None, admin=lambda *a, **k: {"subscriptions": [{"e": "e", "k": {}, "t": types_, "v": list(vendors)}]},
                    send=lambda sub, msg: sent.append(msg["title"]) or "sent"):
                push.main()
            return sent

    def test_who_hears_about_it(self):
        self.assertEqual(self.alerts("critical", ["critical"]), ["Critical: SMA flaw"])
        self.assertEqual(self.alerts("exploited", ["critical"]), [])  # they were alerted when it became critical
        self.assertEqual(self.alerts("exploited", ["critical", "exploited"]), ["Exploited: SMA flaw"])
        self.assertEqual(self.alerts("exploited", ["vendors"], ["SonicWall"]), ["Watchlist: SMA flaw"])  # the maker's name is only in the CVE record
        self.assertEqual(self.alerts("exploited", ["trending"]), [])


if __name__ == "__main__":
    unittest.main()
