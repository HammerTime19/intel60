"""Test of card writing. Changes nothing on the site: no cards, state or site files are written.

Takes the newest news cards on the site, writes each one again from its article the way the pipeline
would, and saves both versions with the article to compare.json. It then tries the second reading on three
of them, and counts how often a page reads differently when nothing happened. Run it from the "Test card accuracy"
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
            title = brief.without_site(brief.page_title(c["url"]), c["source"]) or c["headline"]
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
    out = {"rows": rows, "usage": usage, "reread": reread_test(ai, rows)}
    Path("compare.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")


UPDATE = "UPDATE: After publication the company said that only 7 organizations were affected and that it cannot yet confirm any data was taken."


def reread_test(ai, rows):
    """Re-reading on real pages: unchanged ones must be left alone, and an added update must reach the card."""
    fetch, again = brief.article_text, {}
    for r in rows:
        a = r["article"]
        again[a["url"]] = fetch(a["url"])
        if a["source"] == "BleepingComputer":
            time.sleep(3)
    read = [r for r in rows if again[r["article"]["url"]]]
    noisy = [r["article"]["url"] for r in read if brief.text_hash(again[r["article"]["url"]]) != brief.text_hash(r["article"]["text"])]
    print(f"read again: {len(read)} pages, {len(noisy)} read differently with no update added")

    picked = [r for r in rows if r["new"].get("severity") in ("critical", "high") and r["article"]["url"] not in noisy][:3]
    old_time = brief.iso(brief.now() - brief.dt.timedelta(hours=8))
    cards = [{"source": r["article"]["source"], "url": r["article"]["url"], "headline": r["new"]["headline"], "summary": r["new"]["summary"],
              "source_title": r["article"]["title"], "severity": r["new"]["severity"], "published": r["article"]["published"],
              "added": old_time, "text_hash": brief.text_hash(r["article"]["text"])} for r in picked]
    before = [dict(c) for c in cards]
    updated = {r["article"]["url"]: f"{UPDATE} {r['article']['text']}" for r in picked}
    usage = {"input": 0, "output": 0, "calls": 0, "cost": 0.0}
    brief.article_text = updated.get
    brief.reread(ai, cards, usage)
    brief.article_text = fetch
    print(f"update added to {len(cards)} cards, ${usage['cost']:.3f}")
    return {"read": len(read), "noisy": noisy, "before": before, "after": cards, "usage": usage}


if __name__ == "__main__":
    main()
