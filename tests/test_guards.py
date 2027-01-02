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


class Wording(unittest.TestCase):
    def test_remarks_about_the_source_text_go(self):
        self.assertEqual(guards.plain("Duke was attacked. The brief source text gives no details on methods."), "Duke was attacked.")
        self.assertEqual(guards.plain("AI raised the number of bugs, according to the article, but not breaches."), "AI raised the number of bugs but not breaches.")
        for fine in ("The source code was stolen.", "Attackers sent short text messages. No fix is out.", "The excerpt of the database was posted."):
            self.assertEqual(guards.plain(fine), fine)
        self.assertEqual(guards.plain("The article gives no details."), "The article gives no details.")


class Vendors(unittest.TestCase):
    A, B, C = "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-2001"

    def vuln(self, i, cves, source="SecurityWeek", **more):
        makers = {self.A: "Quantum", self.B: "Quantum", self.C: "Six Apart Ltd."}
        return card(i, f"Story {i}", category="Vulnerability", source=source, cves=list(cves), thread=cves[0],
                    cve_info={v: {"vendor": makers[v], "kev": True} for v in cves}, **more)

    def test_another_vendors_bug_is_not_added(self):
        first = self.vuln("a", [self.A])
        threads.merge(first, self.vuln("b", [self.A, self.B, self.C], day=23))
        self.assertEqual((first["cves"], list(first["cve_info"])), ([self.A, self.B], [self.A, self.B]))

    def test_cisa_entry_joins_the_news_card_that_covers_it(self):
        news, entry = self.vuln("a", [self.A, self.B, self.C]), self.vuln("k", [self.B], source="CISA KEV")
        other = self.vuln("o", [self.C], source="CISA KEV")
        out = threads.merge_all([news, entry, other])
        self.assertEqual([c["id"] for c in out], ["a", "o"])  # the other vendor's entry keeps its own card
        self.assertEqual(out[0]["merged"], ["k"])

    def test_cisa_entry_stays_when_the_news_card_is_not_under_attack(self):
        news, entry = self.vuln("a", [self.A, self.B]), self.vuln("k", [self.B], source="CISA KEV")
        news["cve_info"][self.A]["kev"] = False
        self.assertEqual(len(threads.merge_all([news, entry])), 2)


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
            reply = lambda *a, **k: (json.dumps({"answers": [{"n": 1, "why": "", "same": next(answers)}]}), 1, 1)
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


class OneStoryTwoShapes(unittest.TestCase):
    def test_a_single_cve_card_and_a_two_cve_card_are_compared(self):
        base = {"source": "X", "category": "Vulnerability", "published": "2027-01-01T10:00:00Z", "summary": "Kit targets iOS."}
        one = dict(base, id="a", headline="First exploit chain", cves=["CVE-2027-1111"], thread="CVE-2027-1111")
        two = dict(base, id="b", headline="New exploit kit", cves=["CVE-2027-1111", "CVE-2027-2222"])
        self.assertEqual([c["id"] for c in guards.same_incident_candidates(two, [one])], ["a"])
        self.assertEqual(guards.same_incident_candidates(dict(two, cves=["CVE-2027-3333", "CVE-2027-4444"]), [one]), [])

if __name__ == "__main__":
    unittest.main()
