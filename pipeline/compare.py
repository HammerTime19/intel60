"""Test of card writing. Changes nothing on the site: no cards, state or site files are written.

Takes the newest news cards on the site, writes each one again from its article the way the pipeline
would, and saves both versions with the article to compare.json. Run it from the "Test card accuracy"
workflow; one run costs about $0.20.
"""

import json
import time
from pathlib import Path

import brief
import config

CARDS = 16


def main():
    ai = brief.provider()
    live = sorted(brief.load_json(brief.CARDS_PATH, {})["cards"], key=lambda c: c["added"], reverse=True)
    batch, old = [], []
    for c in (c for c in live if c["source"] != "CISA KEV"):
        text = brief.article_text(c["url"])
        if len(text.split()) > 60:
            title = brief.page_title(c["url"]) or c["headline"]
            batch.append({"source": c["source"], "url": c["url"], "title": title, "published": c["published"], "text": text})
            old.append(c)
        if c["source"] == "BleepingComputer":
            time.sleep(3)
        if len(batch) == CARDS:
            break
    usage, rows = {"input": 0, "output": 0, "calls": 0, "cost": 0.0}, []
    for start in range(0, len(batch), config.BATCH_SIZE):
        part = batch[start:start + config.BATCH_SIZE]
        results, tin, tout = brief.summarize(ai, part, [])
        brief.add_usage(usage, config.MODELS[ai], tin, tout)
        brief.shorten(ai, results, usage)
        drafts = {r.get("i"): dict(r) for r in results}
        brief.fact_check(ai, part, results, usage)
        rows += [{"article": part[r["i"]], "old": old[start + r["i"]], "draft": drafts[r["i"]], "new": r}
                 for r in results if isinstance(r.get("i"), int) and 0 <= r["i"] < len(part) and r.get("summary")]
    print(f"{len(rows)} cards, ${usage['cost']:.3f}")
    Path("compare.json").write_text(json.dumps({"rows": rows, "usage": usage}, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
