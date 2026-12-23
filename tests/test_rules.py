"""Checks for the rules readers rely on: ratings, living cards, official fixes and the patch order. No network."""

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import rules
import threads

OPEN = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LOGIN = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
A, B = "CVE-2026-10001", "CVE-2026-10002"


def card(i, cves=(A,), at="2026-12-10T10:00:00Z", source="SecurityWeek", category="Vulnerability", info=None, **more):
    return {"id": f"c{i}", "headline": f"Story {i}", "summary": f"Summary {i}", "severity": "high", "category": category,
            "cves": list(cves), "source": source, "url": f"https://x.test/{i}", "published": at, "added": at, "also": [], "watch": [],
            "cve_info": info if info is not None else {v: {} for v in cves}, **more}


class Severity(unittest.TestCase):
    def sev(self, info, *a):
        return rules.rate_cve(info, *a)[0]

    def test_levels(self):
        self.assertEqual(self.sev({"kev": True, "cvss": 9.8, "vector": OPEN}), "critical")
        self.assertEqual(self.sev({"kev": True, "cvss": 9.8, "vector": LOGIN}), "high")
        self.assertEqual(self.sev({"kev": True, "cvss": 7.5, "epss": 0.8}), "critical")
        self.assertEqual(self.sev({"kev": True, "cvss": 3.9, "ransomware": True}), "critical")
        self.assertEqual(self.sev({"kev": True, "cvss": 5.0}), "high")
        self.assertEqual(self.sev({"cvss": 9.8, "vector": OPEN, "epss": 0.01}), "high")
        self.assertEqual(self.sev({"cvss": 9.8, "vector": OPEN, "epss": 0.6}), "critical")
        self.assertEqual(self.sev({"cvss": 4.3}), "info")
        self.assertEqual(self.sev({}), "high")  # unknown isn't the same as harmless

    def test_reasons_say_who_and_how_sure(self):
        self.assertIn("exploited (CISA)", rules.rate_cve({"kev": True, "cvss": 9.8})[1])
        self.assertIn("exploited (reported by X)", rules.rate_cve({"cvss": 9.8}, "X")[1])
        self.assertIn("attacks suspected (X)", rules.rate_cve({"cvss": 9.8}, "X", True)[1])
        self.assertIn("no known attacks", rules.rate_cve({"cvss": 9.8})[1])

    def test_vendor_score_fills_in_for_nvd(self):
        self.assertEqual(rules.score({"cvss": None, "cna_cvss": 8.1}), 8.1)
        self.assertEqual(rules.score({"cvss": 0.0, "cna_cvss": 8.1}), 0.0)

    def test_ai_rating_kept_for_other_stories_but_limited(self):
        c = card(1, (), category="Breach", severity="critical")
        c["severity"] = "critical"
        rules.rate_card(c); rules.rate_card(c)
        self.assertEqual((c["severity"], c["rated_by"]), ("critical", "ai"))
        c = card(2, (), category="Threat actor"); c["severity"], c["headline"] = "critical", "Russian man sentenced for attacks"
        rules.rate_card(c)
        self.assertEqual(c["severity"], "info")

    def test_attack_wording(self):
        for text, want in [("The flaw is actively exploited.", "yes"), ("Hackers exploit Ivanti flaw", "yes"),
                           ("No evidence of exploitation in the wild.", "no"), ("Attackers could exploit it remotely.", "no"),
                           ("Attackers exploit SR-IOV by sending crafted commands.", "no"),
                           ("Flaw exploited in suspected attacks. Exploitation suspected but unconfirmed.", "suspected"), ("", "no")]:
            self.assertEqual(rules.attack_state(text), want, text)


class Records(unittest.TestCase):
    def parse(self, affected, **cna):
        return rules.parse_record({"cveMetadata": {"datePublished": "2026-12-09T01:00:00Z"}, "containers": {"cna": {"affected": affected, **cna}}})

    def test_fix_only_when_stated(self):
        r = self.parse([{"vendor": "V", "product": "P", "versions": [{"version": "1.0", "lessThan": "1.5", "status": "affected"}]}])
        self.assertEqual((r["affects"], r["fixed_in"]), ("P 1.0 to before 1.5", "1.5"))
        for v in ({"version": "1.0", "lessThanOrEqual": "1.4", "status": "affected"}, {"version": "all versions", "status": "affected"},
                  {"version": "1.0", "lessThan": "*", "status": "affected"}):
            self.assertNotIn("fixed_in", self.parse([{"vendor": "V", "product": "P", "versions": [v]}]))

    def test_git_hashes_skipped_and_unaffected_is_a_fix(self):
        r = self.parse([{"vendor": "Linux", "product": "Linux", "defaultStatus": "affected", "versions": [
            {"version": "abc123", "lessThan": "def456", "versionType": "git", "status": "affected"},
            {"version": "4.4", "status": "affected"}, {"version": "6.6.159", "status": "unaffected"}]}])
        self.assertEqual((r["affects"], r["fixed_in"]), ("Linux 4.4 onwards", "6.6.159"))

    def test_long_product_names_are_kept_whole(self):
        name = "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software"
        self.assertEqual(self.parse([{"vendor": "Cisco", "product": name}])["affects"], name)

    def test_different_fixes_per_product(self):
        v = lambda n, f: {"vendor": "V", "product": n, "versions": [{"version": "1", "lessThan": f, "status": "affected"}]}
        self.assertEqual(self.parse([v("P", "2"), v("Q", "3")])["fixed_in"], "Depends on the product")

    def test_advisory(self):
        refs = [{"url": "https://news.test/a"}, {"url": "https://fortiguard.fortinet.com/psirt/1"}]
        self.assertEqual(self.parse([{"vendor": "Fortinet", "product": "P"}], references=refs)["advisory"], refs[1]["url"])
        self.assertNotIn("advisory", self.parse([{"vendor": "Acme", "product": "P"}], references=refs))
        self.assertNotIn("advisory", self.parse([{"vendor": "V", "product": "P"}], references=[{"url": "javascript:alert(1)", "tags": ["vendor-advisory"]}]))

    def test_empty_or_odd_records(self):
        self.assertEqual(rules.parse_record({}), {})
        self.parse([{}, {"vendor": "n/a", "product": "n/a", "versions": [{}]}], metrics=[{}], solutions=[{}])


class LivingCards(unittest.TestCase):
    def test_same_cve_becomes_one_card_with_the_first_id(self):
        cards = threads.merge_all([card(2, at="2026-12-12T10:00:00Z", source="Dark Reading"), card(1)])
        self.assertEqual([c["id"] for c in cards], ["c1"])
        c = cards[0]
        self.assertEqual((c["headline"], c["source"], c["merged"]), ("Story 2", "Dark Reading", ["c2"]))
        self.assertEqual([a["source"] for a in c["also"]], ["SecurityWeek"])
        again = threads.merge_all(copy.deepcopy(cards))
        self.assertEqual(again, cards)  # running it again changes nothing

    def test_late_arrival_never_replaces_the_card_readers_have(self):
        late = card(2, at="2026-12-09T10:00:00Z"); late["added"] = "2026-12-11T10:00:00Z"
        c, = threads.merge_all([late, card(1)])
        self.assertEqual((c["id"], c["headline"]), ("c1", "Story 1"))

    def test_kev_text_never_replaces_a_news_summary(self):
        c, = threads.merge_all([card(1), card(2, at="2026-12-12T00:00:00Z", source="CISA KEV")])
        self.assertEqual(c["headline"], "Story 1")
        self.assertNotIn("CISA KEV", [a["source"] for a in c["also"]])

    def test_breaches_and_roundups_stay_separate(self):
        many = [f"CVE-2026-2000{i}" for i in range(6)]
        self.assertEqual(len(threads.merge_all([card(1), card(2, category="Breach"), card(3, many + [A])])), 3)

    def test_roundup_naming_one_cve_does_not_take_over_its_card(self):
        r = card(2, at="2026-12-12T10:00:00Z"); r["headline"] = "CISA KEV adds 22 flaws from AI-assisted attacks"
        self.assertEqual([c["headline"] for c in threads.merge_all([card(1), r])], ["Story 1", r["headline"]])

    def test_story_about_several_known_bugs_joins_each(self):
        out = threads.merge_all([card(1), card(2, (B,)), card(3, (A, B), at="2026-12-12T10:00:00Z")])
        self.assertEqual([len(c.get("stories")) for c in out], [2, 2])
        self.assertEqual([c["headline"] for c in out], ["Story 1", "Story 2"])

    def test_confirmed_attacks_replace_suspected(self):
        s = {"by": "X", "at": "", "url": "u", "state": "suspected"}
        c, = threads.merge_all([card(1, exploited=s), card(2, at="2026-12-12T10:00:00Z", exploited={**s, "state": "yes"})])
        self.assertEqual(c["exploited"]["state"], "yes")

    def test_timeline_in_order(self):
        info = {A: {"disclosed": "2026-12-09", "kev": True, "kev_added": "2026-12-11", "due": "2026-12-14", "epss": 0.9,
                    "jump": {"from": 0.01, "to": 0.4, "at": "2026-12-10T12:00:00Z"}}}
        c, = threads.merge_all([card(1, info=info)])
        self.assertEqual([e["type"] for e in threads.timeline(c)], ["disclosed", "story", "epss", "kev"])
        self.assertIn("1% to 40%", threads.timeline(c)[2]["text"])


class PatchFirst(unittest.TestCase):
    def test_old_bug_in_the_news_is_not_first(self):
        cves = {"CVE-2017-1": {"kev": True, "kev_added": "2022-01-01", "disclosed": "2017-10-19", "epss": 1.0, "cvss": 9.8},
                "CVE-2022-1": {"kev": True, "kev_added": "2026-12-16", "disclosed": "2022-03-01", "epss": 0.9, "cvss": 9.8, "vector": OPEN},
                A: {"disclosed": "2026-12-09", "cvss": 9.8, "epss": 0.2}, B: {"kev": True, "disclosed": "2026-12-09", "cvss": 5.0}}
        ranked, older = rules.patch_first(cves, cves, "2026-12-15")
        self.assertEqual((ranked, older), (["CVE-2022-1", B, A], ["CVE-2017-1"]))


class CourtStories(unittest.TestCase):
    def test_court_stories_are_never_urgent_however_they_are_worded(self):
        for h in ("Russian man sentenced to 100 months", "Russian man gets 100 months for oil, gas hacking", "Hacker gets nine years in prison", "Hacker jailed over bank theft"):
            card = {"headline": h, "category": "Threat actor", "severity": "critical", "cves": []}
            rules.rate_card(card)
            self.assertEqual(card["severity"], "info", h)
        card = {"headline": "Gang hits 40 hospitals", "category": "Ransomware", "severity": "critical", "cves": []}
        rules.rate_card(card)
        self.assertEqual(card["severity"], "critical")


if __name__ == "__main__":
    unittest.main()
