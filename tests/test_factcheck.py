"""The fact check's own logic. The AI is replaced, so nothing is sent or spent."""

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
try:
    import brief
except ImportError:  # run without the pipeline's packages
    brief = None
import config

ARTICLE = ("Police seized servers of the Akira gang on Monday. The data of up to 4,300 people may have been copied. "
           "The company said no passwords were taken.")


def claim(k, evidence, text=""):
    return {"k": k, "text": text, "evidence": evidence}


GOOD = [claim(0, [0]), claim(1, [2]), claim(2, [0])]  # two summary sentences, then the reason


@unittest.skipIf(brief is None, "pipeline packages not installed")
class FactCheck(unittest.TestCase):
    rewrite = False

    def run_check(self, claims=GOOD, spent=0.0, fail=(), severity="high", summary=None, reply=None, second=None, **more):
        draft = {"i": 0, "headline": "Gang dismantled", "reason": "Gang servers seized", "severity": severity, "exploited": "yes",
                 "summary": summary or "Police seized servers belonging to the Akira gang on Monday this week. The company said that no passwords at all were taken from it."}
        check = {"i": 0, "claims": claims, "severity": severity, "exploited": "no", "critical_ground": "none", **more}
        used = []

        def model(name, system, user, max_tokens, model=None, schema=None):
            used.append(model)
            if model in fail:
                raise RuntimeError("down")
            if second is not None and len(used) > 1:
                return json.dumps({"checks": [dict(check, claims=second)]}), 1000, 100
            return json.dumps({"checks": [check] if reply is None else reply}), 1000, 100
        usage = {"input": 0, "output": 0, "calls": 0, "cost": spent}
        with mock.patch.object(brief, "call_model", model), mock.patch.object(brief, "log", lambda m: None):
            brief.fact_check("anthropic", [{"source": "The Record", "title": "Police seize Akira servers", "published": "", "text": ARTICLE}], [draft], usage, rewrite=self.rewrite)
        return draft, used, usage

    def test_headline_is_the_publishers(self):
        self.assertEqual(self.run_check()[0]["headline"], "Police seize Akira servers")

    def test_a_headline_the_article_does_not_support_is_corrected(self):
        self.assertEqual(self.run_check(headline="Police seize some Akira servers.")[0]["headline"], "Police seize some Akira servers")
        self.assertEqual(self.run_check(headline="Police seize 40 Akira servers")[0]["headline"], "Police seize Akira servers")

    def test_long_summaries_lose_whole_sentences_only(self):
        first = "Police seized servers belonging to the Akira gang on Monday, officials said this week."
        draft = self.run_check([claim(k, [0]) for k in range(9)], summary=" ".join([first] * 8))[0]
        self.assertLessEqual(brief.words(draft["summary"]), brief.MAX_WORDS)
        self.assertEqual(draft["summary"], " ".join([first] * (brief.words(draft["summary"]) // brief.words(first))))

    def test_a_missing_fact_is_added_last_only_if_proven(self):
        said = "Police seized servers belonging to the Akira gang on Monday."
        draft = self.run_check(missing={"text": said, "evidence": [0]})[0]
        self.assertTrue(draft["summary"].endswith(said))
        for bad in ({"text": "A second flaw is fixed in version 9.9.", "evidence": [0]}, {"text": said, "evidence": []}):
            self.assertFalse(self.run_check(missing=bad)[0]["summary"].endswith(bad["text"]))

    def test_the_added_sentence_survives_shortening(self):
        long = "Police seized servers belonging to the Akira gang on Monday, officials said this week."
        said = "Police seized servers belonging to the Akira gang on Monday."
        draft = self.run_check([claim(k, [0]) for k in range(9)], summary=" ".join([long] * 8), missing={"text": said, "evidence": [0]})[0]
        self.assertTrue(draft["summary"].endswith(said))
        self.assertLessEqual(brief.words(draft["summary"]), brief.MAX_WORDS)

    def test_proven_claims_stay_and_are_paid_for(self):
        draft, _, usage = self.run_check()
        self.assertTrue(draft["summary"].startswith("Police seized") and draft["summary"].endswith("taken from it."))
        self.assertEqual(draft["reason"], "Gang servers seized")
        self.assertAlmostEqual(usage["cost"], 0.003)

    def test_a_claim_without_evidence_or_unchecked_is_removed(self):
        draft = self.run_check([claim(0, [0]), claim(1, [])], summary="Police seized servers belonging to the Akira gang on Monday, officials said this week. The gang was dismantled.")[0]
        self.assertNotIn("dismantled", draft["summary"])
        self.assertEqual(draft["reason"], "")
        self.assertNotIn("dismantled", self.run_check([claim(0, [0]), claim(1, [9])], summary="Police seized servers. The gang was dismantled.")[0]["summary"])

    def test_code_overrules_the_checker(self):
        for wrong in ("The data of 9,000 people may have been copied by the gang.", "The data of 4,300 people was copied by the gang."):
            draft = self.run_check([claim(0, [0]), claim(1, [1]), claim(2, [0])], summary=f"Police seized servers belonging to the Akira gang on Monday, officials said this week. {wrong}", second=[claim(1, [], "drop")])[0]
            self.assertNotIn("copied", draft["summary"], wrong)

    def test_a_second_look_decides_about_a_word_of_caution(self):
        said = "Police seized servers belonging to the Akira gang on Monday, officials said this week. The data of 4,300 people was copied by the gang."
        draft, used, _ = self.run_check([claim(0, [0]), claim(1, [1]), claim(2, [0])], summary=said)
        self.assertEqual(len(used), 2)
        self.assertIn("copied", draft["summary"])  # the stand-in checker confirms it on the second look

    def test_losing_the_opening_sentence_rewrites_the_card(self):
        self.rewrite = True
        new = {"i": 0, "headline": "h", "reason": "", "severity": "high", "summary": "Police seized servers belonging to the Akira gang on Monday, officials said this week."}
        with mock.patch.object(brief, "summarize", lambda *a: ([dict(new)], 1, 1)), mock.patch.object(brief, "shorten", lambda *a: None):
            draft = self.run_check([claim(0, []), claim(1, [2]), claim(2, [0])])[0]
        self.assertEqual(draft["summary"], brief.UNVERIFIED)  # the rewrite fails the same stand-in check
        self.assertEqual(draft["reason"], "")

    def test_nothing_provable_leaves_no_claims(self):
        draft = self.run_check([])[0]
        self.assertEqual((draft["summary"], draft["reason"]), (brief.UNVERIFIED, ""))

    def test_severity_is_never_raised_and_critical_needs_a_ground(self):
        self.assertEqual(self.run_check(severity="high")[0]["severity"], "high")
        self.assertEqual(self.run_check(severity="critical")[0]["severity"], "high")
        self.assertEqual(self.run_check(severity="critical", critical_ground="essential_services")[0]["severity"], "critical")

    def test_wrong_exploited_tag_is_removed(self):
        self.assertEqual(self.run_check()[0]["exploited"], "no")

    def test_cheaper_model_takes_over_when_the_budget_is_used_or_the_first_fails(self):
        self.assertEqual(self.run_check(spent=config.FACT_CHECK_SWITCH_USD)[1], [config.FACT_CHECK_CHEAP_MODEL])
        self.assertEqual(self.run_check(fail=[config.FACT_CHECK_MODEL])[1], [config.FACT_CHECK_MODEL, config.FACT_CHECK_CHEAP_MODEL])

    def test_unchecked_cards_are_held_back(self):
        with self.assertRaises(Exception):
            self.run_check(reply=[])


@unittest.skipIf(brief is None, "pipeline packages not installed")
class Reread(unittest.TestCase):
    def run_reread(self, text, age=8, changed=True):
        stamp = brief.iso(brief.now() - brief.dt.timedelta(hours=age))
        card = {"source": "The Record", "url": "u", "headline": "Old headline", "summary": "Old summary.", "severity": "high",
                "published": stamp, "added": stamp, "text_marks": brief.marks(ARTICLE), "source_title": "Old headline"}
        update = {"i": 0, "changed": changed, "headline": "New headline", "summary": "New summary.", "reason": "", "severity": "high", "exploited": "no"}
        with mock.patch.multiple(brief, article_text=lambda u, limit=None: text, page_title=lambda u: "New headline | The Record", log=lambda m: None,
                                 call_model=lambda *a, **k: (json.dumps({"updates": [update]}), 1, 1), fact_check=lambda *a, **k: None):
            brief.reread("anthropic", [card], {"input": 0, "output": 0, "calls": 0, "cost": 0.0})
        return card

    def test_changed_article_updates_the_card(self):
        card = self.run_reread(ARTICLE + " A second victim came forward.")
        self.assertEqual((card["headline"], card["summary"], card["reread"]), ("New headline", "New summary.", True))

    def test_unchanged_fresh_or_immaterial_leaves_the_card(self):
        self.assertEqual(self.run_reread(ARTICLE)["summary"], "Old summary.")
        self.assertEqual(self.run_reread("Different. Text.", age=1)["summary"], "Old summary.")
        self.assertEqual(self.run_reread(ARTICLE + " Join our webinar.", changed=False)["summary"], "Old summary.")

    def test_only_new_sentences_are_reported(self):
        self.assertEqual(brief.new_sentences(ARTICLE + " A second victim came forward.", brief.marks(ARTICLE)), ["A second victim came forward."])

    def test_site_name_is_cut_from_a_page_title(self):
        self.assertEqual(brief.without_site("Gang hit - BleepingComputer", "BleepingComputer"), "Gang hit")
        self.assertEqual(brief.without_site("Gang hit | The Record", "The Record"), "Gang hit")


@unittest.skipIf(brief is None, "pipeline packages not installed")
class Roundups(unittest.TestCase):
    def test_roundups_are_skipped_and_news_is_not(self):
        for title in ("In Other News: RSA Research, Polish Firms Hacked", "ThreatsDay roundup: PyPI poisoning",
                      "The biggest cyberattack stories of 2026", "2026 year in review"):
            self.assertTrue(brief.excluded({"title": title}), title)
        self.assertFalse(brief.excluded({"title": "Hackers leak news site subscriber data"}))


class Shorten(unittest.TestCase):
    def test_only_long_summaries_are_cut_and_only_if_they_get_shorter(self):
        cards = [{"i": 0, "summary": "a " * 60}, {"i": 1, "summary": "b " * 95}, {"i": 2, "summary": "c " * 95}]
        reply = {"items": [{"i": 0, "summary": "x " * 40}, {"i": 1, "summary": "y " * 60}, {"i": 2, "summary": "z " * 99}]}
        usage = {"input": 0, "output": 0, "calls": 0, "cost": 0.0}
        with mock.patch.object(brief, "call_model", lambda *a, **k: (json.dumps(reply), 10, 10)):
            brief.shorten("anthropic", cards, usage)
        self.assertEqual([c["summary"][0] for c in cards], ["a", "y", "c"])

    def test_when_shortening_fails_whole_sentences_are_dropped(self):
        long = "The U.S. agency said 1.5 million people were hit. " + "It is still looking into what happened there. " * 9
        cards = [{"i": 0, "summary": long.strip()}]
        with mock.patch.object(brief, "call_model", side_effect=RuntimeError("down")), mock.patch.object(brief, "log", lambda m: None):
            brief.shorten("anthropic", cards, {"input": 0, "output": 0, "calls": 0, "cost": 0.0})
        s = cards[0]["summary"]
        self.assertTrue(s.startswith("The U.S. agency said 1.5 million people were hit.") and s.endswith("there."))
        self.assertTrue(40 < brief.words(s) <= brief.MAX_WORDS)


if __name__ == "__main__":
    unittest.main()
