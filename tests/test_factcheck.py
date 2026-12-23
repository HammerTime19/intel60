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

OK = {"i": 0, "ok": True, "problem": "", "headline": "", "summary": "", "reason": "", "severity": "high", "exploited": "no",
      "critical_ground": "none"}


@unittest.skipIf(brief is None, "pipeline packages not installed")
class FactCheck(unittest.TestCase):
    def run_check(self, reply, spent=0.0, fail=(), severity="high"):
        draft = {"i": 0, "headline": "Gang dismantled", "summary": "S", "reason": "R", "severity": severity, "exploited": "yes"}
        used = []

        def model(name, system, user, max_tokens, model=None, schema=None):
            used.append(model)
            if model in fail:
                raise RuntimeError("down")
            return json.dumps({"checks": reply}), 1000, 100
        usage = {"input": 0, "output": 0, "calls": 0, "cost": spent}
        with mock.patch.object(brief, "call_model", model), mock.patch.object(brief, "log", lambda m: None):
            brief.fact_check("anthropic", [{"source": "The Record", "title": "T", "published": "", "text": "x"}], [draft], usage)
        return draft, used, usage

    def test_right_card_is_untouched(self):
        self.assertEqual(self.run_check([OK])[0]["headline"], "Gang dismantled")

    def test_correction_is_applied_and_paid_for(self):
        draft, _, usage = self.run_check([dict(OK, ok=False, headline="Gang's servers seized", severity="info", exploited="suspected")])
        self.assertEqual((draft["headline"], draft["summary"], draft["severity"], draft["exploited"]), ("Gang's servers seized", "S", "info", "suspected"))
        self.assertAlmostEqual(usage["cost"], 0.003)

    def test_severity_is_never_raised(self):
        self.assertEqual(self.run_check([dict(OK, ok=False, severity="critical")])[0]["severity"], "high")

    def test_cheaper_model_takes_over_when_the_budget_is_used_or_the_first_fails(self):
        self.assertEqual(self.run_check([OK], spent=config.FACT_CHECK_SWITCH_USD)[1], [config.FACT_CHECK_CHEAP_MODEL])
        self.assertEqual(self.run_check([OK], fail=[config.FACT_CHECK_MODEL])[1], [config.FACT_CHECK_MODEL, config.FACT_CHECK_CHEAP_MODEL])

    def test_critical_needs_a_ground(self):
        self.assertEqual(self.run_check([OK | {"severity": "critical"}], severity="critical")[0]["severity"], "high")
        self.assertEqual(self.run_check([OK | {"severity": "critical", "critical_ground": "essential_services"}], severity="critical")[0]["severity"], "critical")

    def test_wrong_exploited_tag_is_removed(self):
        self.assertEqual(self.run_check([OK])[0]["exploited"], "no")

    def test_card_with_an_invented_number_is_checked_again_then_held(self):
        draft, used, _ = self.run_check([dict(OK, ok=False, summary="It hit 4,300 people.")])
        self.assertEqual((len(used), draft.get("hold")), (2, True))

    def test_unchecked_cards_are_held_back(self):
        with self.assertRaises(Exception):
            self.run_check([])


@unittest.skipIf(brief is None, "pipeline packages not installed")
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
