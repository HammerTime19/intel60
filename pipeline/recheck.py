"""One-off: runs the live fact check over the cards already on the site and saves its corrections to
compare.json for review. Changes nothing itself. Run it from the "Test card accuracy" workflow with recheck on."""

import copy
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import brief
import config


def article(card):
    if card["source"] == "BleepingComputer":  # one at a time, or it refuses
        time.sleep(4)
    return brief.article_text(card["url"])


def main():
    ai = brief.provider()
    everything = brief.load_json(brief.CARDS_PATH, {})["cards"]
    notes = []
    joins, join_usage = [], {"input": 0, "output": 0, "calls": 0, "cost": 0.0}
    try:
        joins = brief.same_incidents(ai, everything, everything, join_usage, notes)
    except Exception as e:
        print(f"same-incident check failed: {e}")
    print(f"{len(joins)} pairs about the same incident, ${join_usage['cost']:.3f}")
    since = os.environ.get("SINCE") or ""
    cards = [c for c in everything if c["source"] != "CISA KEV" and c["added"] >= since]
    slow = [c for c in cards if c["source"] == "BleepingComputer"]
    fast = [c for c in cards if c["source"] != "BleepingComputer"]
    with ThreadPoolExecutor(1) as one, ThreadPoolExecutor(6) as six:
        a, b = one.map(article, slow), six.map(article, fast)
        texts = {c["id"]: t for c, t in list(zip(fast, b)) + list(zip(slow, a))}
    unread = [c["id"] for c in cards if len(texts[c["id"]].split()) < 60]
    todo = [c for c in cards if c["id"] not in unread]
    problems, apply = {}, brief.apply_check
    brief.apply_check = lambda r, k: (problems.__setitem__(r["id"], k["problem"]), apply(r, k))

    def check(part):
        items = [{"source": c["source"], "title": "", "published": c["published"], "text": texts[c["id"]]} for c in part]
        drafts = [{"i": n, "id": c["id"], "headline": c["headline"], "summary": c["summary"], "reason": c.get("reason") or "",
                   "severity": c["severity"], "exploited": (c.get("exploited") or {}).get("state", "no")} for n, c in enumerate(part)]
        before, usage = copy.deepcopy(drafts), {"input": 0, "output": 0, "calls": 0, "cost": 0.0}
        try:
            brief.fact_check(ai, items, drafts, usage)
            brief.shorten(ai, drafts, usage)
        except Exception as e:
            print(f"batch failed: {e}")
            unread.extend(c["id"] for c in part)
            return [], usage
        return [{"before": x, "after": y} for x, y in zip(before, drafts)], usage

    parts = [todo[k:k + config.BATCH_SIZE] for k in range(0, len(todo), config.BATCH_SIZE)]
    with ThreadPoolExecutor(4) as pool:
        done = list(pool.map(check, parts))
    rows = [dict(r, problem=problems.get(r["before"]["id"], "")) for part, _ in done for r in part]
    cost = sum(u["cost"] for _, u in done)
    Path("compare.json").write_text(json.dumps({"rows": rows, "joins": joins, "notes": notes, "join_cost": join_usage["cost"], "unread": unread, "cost": cost, "input": sum(u["input"] for _, u in done),
                                                "output": sum(u["output"] for _, u in done), "calls": sum(u["calls"] for _, u in done)}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{len(rows)} cards checked, {sum(r['before'] != r['after'] for r in rows)} corrected, {len(unread)} not readable, ${cost:.2f}")


if __name__ == "__main__":
    main()
