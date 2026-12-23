"""Exam for the fact check. Changes nothing on the site: no cards, state or site files are written.

1. Cards from tests/factcheck_cases.json, wrong ones that were later corrected by hand mixed with right ones,
   are checked against their articles by both fact-check models.
2. The newest stories go through the whole process: article, draft card, fact check.
Writes compare.json. Run it from the "Compare article summaries" workflow; one run costs about $0.50.
"""

import copy
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import brief
import config

CASES = Path(__file__).resolve().parent.parent / "tests" / "factcheck_cases.json"
PER_FEED = 3


def new_usage():
    return {"input": 0, "output": 0, "calls": 0, "cost": 0.0}


def exam(ai, cases, model):
    """Runs the live fact_check with one model. Returns the checked drafts and what it cost."""
    keep = config.FACT_CHECK_MODEL, config.FACT_CHECK_CHEAP_MODEL
    config.FACT_CHECK_MODEL = config.FACT_CHECK_CHEAP_MODEL = model
    checked, usage, problems = [], new_usage(), {}
    apply = brief.apply_check
    brief.apply_check = lambda r, c: (problems.__setitem__(id(r), c), apply(r, c))
    for start in range(0, len(cases), config.BATCH_SIZE):
        part = cases[start:start + config.BATCH_SIZE]
        drafts = [dict(copy.deepcopy(c["card"]), i=n) for n, c in enumerate(part)]
        try:
            brief.fact_check(ai, part, drafts, usage)
        except Exception as e:
            print(f"batch {start} failed: {e}")
        checked += [dict(d, check=problems.get(id(d))) for d in drafts]
    brief.apply_check = apply
    config.FACT_CHECK_MODEL, config.FACT_CHECK_CHEAP_MODEL = keep
    return checked, usage


def main():
    ai = brief.provider()
    cases = json.loads(CASES.read_text(encoding="utf-8")) if os.environ.get("EXAM") != "false" else []
    order = sorted(range(len(cases)), key=lambda k: cases[k]["url"][::-1])  # mixes right and wrong cards
    cases = [cases[k] for k in order]
    for c in cases:
        text = brief.article_text(c["url"])
        c["title"], c["text"] = "", text
        if c["source"] == "BleepingComputer":
            time.sleep(3)
    cases = [c for c in cases if len(c["text"].split()) > 60]
    out = {"exam": {}, "cases": cases}
    with ThreadPoolExecutor(1) as pool:  # one at a time: exam() swaps the configured model
        for model in (config.FACT_CHECK_MODEL, config.FACT_CHECK_CHEAP_MODEL) if cases else ():
            checked, usage = pool.submit(exam, ai, cases, model).result()
            done = [(c, d) for c, d in zip(cases, checked) if d["check"]]
            wrong = [d for c, d in done if c["wrong"]]
            right = [d for c, d in done if not c["wrong"]]
            print(f"{model}: caught {sum(not d['check']['ok'] for d in wrong)} of {len(wrong)} wrong cards, "
                  f"flagged {sum(not d['check']['ok'] for d in right)} of {len(right)} right ones, ${usage['cost']:.3f}")
            out["exam"][model] = {"checked": checked, "usage": usage}

    stories = [it for name, url in config.FEEDS for it in brief.fetch_rss(name, url)[:PER_FEED]]
    for it in stories:
        text = brief.article_text(it["url"])
        if len(text.split()) > len(it["text"].split()) + 20:
            it["text"] = text
    usage, fresh = new_usage(), []
    write_cost = 0
    for start in range(0, len(stories), config.BATCH_SIZE):
        batch = stories[start:start + config.BATCH_SIZE]
        results, tin, tout = brief.summarize(ai, batch, [])
        brief.add_usage(usage, config.MODELS[ai], tin, tout)
        write_cost = usage["cost"] if not start else write_cost
        drafts = copy.deepcopy(results)
        brief.shorten(ai, results, usage)
        brief.fact_check(ai, batch, results, usage)
        brief.shorten(ai, results, usage)
        fresh += [{"title": batch[d["i"]]["title"], "url": batch[d["i"]]["url"], "text": batch[d["i"]]["text"], "draft": d, "final": r} for d, r in zip(drafts, results)]
    out["fresh"], out["fresh_usage"] = fresh, usage
    print(f"{len(fresh)} new stories: ${usage['cost']:.3f} (first batch written for ${write_cost:.4f})")
    Path("compare.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
