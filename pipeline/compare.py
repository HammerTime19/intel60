"""Before/after test for full-article summaries.

Takes the newest stories from each feed and has the AI write each one twice: from the short RSS
excerpt (before) and from the full article text (after). Writes both to compare.json and a table
to the GitHub run summary. It changes nothing: no cards, state or site files are written.
Run it from the "Compare article summaries" workflow.
"""

import json
import os
from pathlib import Path

import brief
import config

PER_FEED = 2


def summarize_all(ai, items):
    """{story index: card} for every story, in batches like the pipeline."""
    out = {}
    for start in range(0, len(items), config.BATCH_SIZE):
        cards, _, _ = brief.summarize(ai, items[start:start + config.BATCH_SIZE], [])
        for r in cards:
            try:
                out[start + int(r["i"])] = r
            except (KeyError, TypeError, ValueError):
                pass
    return out


def main():
    ai = brief.provider()
    stories = [it for name, url in config.FEEDS for it in brief.fetch_rss(name, url)[:PER_FEED]]
    full = [dict(it) for it in stories]
    for it in full:
        text = brief.article_text(it["url"])
        if len(text.split()) > len(it["text"].split()) + 20:
            it["text"] = text

    before, after = summarize_all(ai, stories), summarize_all(ai, full)
    rows = []
    for k, it in enumerate(stories):
        b, a = before.get(k, {}), after.get(k, {})
        rows.append({
            "source": it["source"], "title": it["title"], "url": it["url"],
            "input_words": {"before": len(it["text"].split()), "after": len(full[k]["text"].split())},
            "before": {f: b.get(f) for f in ("skip", "headline", "summary", "severity", "cves", "attack")},
            "after": {f: a.get(f) for f in ("skip", "headline", "summary", "severity", "cves", "attack")},
        })
    Path("compare.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")

    words = lambda r, side: len((r[side]["summary"] or "").split())
    lines = ["| Outlet | Story | Input words (before / after) | Card words (before / after) |", "|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['source']} | {r['title'][:70]} | {r['input_words']['before']} / {r['input_words']['after']} | {words(r, 'before')} / {words(r, 'after')} |")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        Path(summary).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
