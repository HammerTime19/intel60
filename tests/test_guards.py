"""The checks code makes on every card, and joining cards about one incident."""

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import guards
import rules
import threads

try:
    import brief
except ImportError:  # run without the pipeline's packages
    brief = None


def card(i, headline, summary="Voya Financial disclosed it.", day=22, **more):
    at = f"2026-12-{day}T09:00:00Z"
    return {"id": i, "headline": headline, "summary": summary, "severity": "high", "category": "Breach", "cves": [], "watch": [],
            "source": f"S{i}", "url": f"https://x/{i}", "published": at, "added": at, "also": [], **more}


class Numbers(unittest.TestCase):
    def test_invented_numbers_and_ids_are_found(self):
        article = "About 4.4 million people and nine sites were hit in 2025. CVE-2026-12345 scored 9.8, says 1,200 staff."
        self.assertEqual(guards.unsupported("4.4 million people, 9 sites, 1,200 staff, CVE-2026-12345, in 2026.", article), [])
        self.assertEqual(guards.unsupported("5 million people and CVE-2026-99999.", article), ["CVE-2026-99999", "5"])


class Incidents(unittest.TestCase):
    def setUp(self):
        self.a = card("a", "Voya Financial breach exposes advisors' data", reason="old", ai_severity="critical")
        self.b = card("b", "Voya Financial breach hits 8,400 advisors", day=23, reason="new", ai_severity="high")
        self.c = card("c", "Fidelity reports breach", "Fidelity International warned people.", day=23)

    def test_only_cards_sharing_a_name_are_compared(self):
        self.assertEqual([x["id"] for x in guards.same_incident_candidates(self.b, [self.a, self.c])], ["a"])

    def test_vulnerability_cards_are_left_to_their_cve(self):
        self.b.update(category="Vulnerability", cves=["CVE-2026-1111"])
        self.assertEqual(guards.same_incident_candidates(self.b, [self.a]), [])

    def test_newest_report_gives_text_and_rating_and_the_link_stays(self):
        threads.merge_incident(self.a, self.b)
        rules.rate_card(self.a)
        self.assertEqual((self.a["id"], self.a["headline"], self.a["severity"], self.a["why"]), ("a", self.b["headline"], "high", ["new"]))
        self.assertEqual((self.a["merged"], [e["type"] for e in threads.timeline(self.a)]), (["b"], ["story", "story"]))

    @unittest.skipIf(brief is None, "pipeline packages not installed")
    def test_both_models_must_agree(self):
        for second, left in ((True, 2), (False, 3)):
            self.setUp()
            answers = iter([True, second])
            reply = lambda *a, **k: (json.dumps({"answers": [{"new": "b", "earlier": "a", "why": "", "same": next(answers)}]}), 1, 1)
            with mock.patch.object(brief, "call_model", reply), mock.patch.object(brief, "log", lambda m: None):
                out = brief.join_incidents("anthropic", [self.b, self.c], [self.a, self.b, self.c], {"input": 0, "output": 0, "calls": 0, "cost": 0.0})
            self.assertEqual(len(out), left)


class Tags(unittest.TestCase):
    def test_only_vulnerabilities_keep_an_exploited_tag(self):
        c = card("a", "WhatsApp malware", exploited={"state": "yes"})
        rules.rate_card(c)
        self.assertNotIn("exploited", c)

    def test_final_list_is_checked(self):
        bad = guards.problems([card("a", "Same headline"), card("b", "Same headline"), card("c", "Other", "It stops in the")])
        self.assertEqual([i for i, _ in bad], ["b", "c"])


if __name__ == "__main__":
    unittest.main()
