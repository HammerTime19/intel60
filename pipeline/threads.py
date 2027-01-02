"""Living cards: one card per vulnerability, updated as the story develops.

A vulnerability story belongs to the thread of its main CVE. The first story creates the card and
later ones update it, so its link never changes. A story about several CVEs that all have cards
already is added to each of them. Other round-ups, and breaches or malware that merely use a flaw,
stay separate cards. A breach or campaign without a main CVE gets one living card too, once
brief.join_incidents has confirmed that two stories are about the same incident.
"""

import datetime as dt
import re

import rules

MAX_STORIES = 12
ROUNDUP = re.compile(r"\b(?:[2-9]|\d{2,})\s+(?:\w+\s+)?(?:flaws|vulnerabilities|bugs|CVEs)\b", re.I)  # "CISA adds 22 flaws"


def thread_key(card):
    """The one CVE this story is about, or None for a round-up or a story that isn't about a vulnerability."""
    cves = card.get("cves") or []
    if card.get("category") != "Vulnerability" or not cves or card.get("roundup"):
        return None
    if card.get("thread") in cves:
        return card["thread"]
    named = [v for v in cves if v in card.get("headline", "")]
    if len(named) == 1:
        return named[0]
    if ROUNDUP.search(card.get("headline", "")):  # it may name only one of the many CVEs it covers
        return None
    if len(cves) == 1:
        return cves[0]
    # "patches three bugs, one exploited": the story is about the exploited one
    kev = [v for v in cves if ((card.get("cve_info") or {}).get(v) or {}).get("kev")]
    return kev[0] if len(kev) == 1 and len(cves) <= 3 else None


def activity(card):
    """When this card last had real news: used for sorting and for how long it stays."""
    return max(card["published"], card.get("updated") or "")


def _story(card):
    return {"at": card["published"], "id": card["id"], "headline": card["headline"], "source": card["source"], "url": card["url"]}


def vendor(info):
    return re.sub(r"\W+", " ", (info or {}).get("vendor") or "").strip().lower()


def same_vendor(card, cve, other=None):
    """False only when the official records name different vendors for the card's CVE and this one."""
    infos = {**((other or {}).get("cve_info") or {}), **(card.get("cve_info") or {})}
    mine, its = vendor(infos.get(card.get("thread"))), vendor(infos.get(cve))
    return not mine or not its or mine == its


def merge(old, new):
    """Folds a newer story into the card for the same CVE."""
    old.setdefault("stories", [_story(old)])
    if all(s["url"] != new["url"] for s in old["stories"]):
        old["stories"] += new.get("stories") or [_story(new)]
        old["stories"] = sorted(old["stories"], key=lambda s: s["at"])
        if len(old["stories"]) > MAX_STORIES:  # keep the first report and the newest ones
            old["stories"] = old["stories"][:1] + old["stories"][-(MAX_STORIES - 1):]
    old["merged"] = list(dict.fromkeys((old.get("merged") or []) + [new["id"]] + (new.get("merged") or [])))

    have = {old["source"]} | {a["source"] for a in old.get("also") or []}
    for a in [{"source": new["source"], "url": new["url"]}] + (new.get("also") or []):
        if a["source"] not in have and a["source"] != "CISA KEV":
            old.setdefault("also", []).append(a)
            have.add(a["source"])

    rank = {"suspected": 1, "yes": 2}
    if rank.get((new.get("exploited") or {}).get("state"), 0) > rank.get((old.get("exploited") or {}).get("state"), 0):
        old["exploited"] = new["exploited"]
    for v in new.get("cves") or []:
        # a story can cover two vendors' bugs: this card only takes the ones from its own vendor
        if v not in old["cves"] and len(old["cves"]) < 6 and same_vendor(old, v, new):
            old["cves"].append(v)
    for v, info in (new.get("cve_info") or {}).items():
        if v in old["cves"]:
            mine = old.setdefault("cve_info", {}).setdefault(v, {})
            for k, val in info.items():
                if val is not None and (mine.get(k) is None or k in ("kev", "epss", "pct")):
                    mine[k] = val
    for t in new.get("attack") or []:
        if all(t["id"] != x["id"] for x in old.get("attack") or []) and len(old.get("attack") or []) < 2:
            old.setdefault("attack", []).append(t)
    old["watch"] = list(dict.fromkeys((old.get("watch") or []) + (new.get("watch") or [])))

    # the newest report has the current picture; CISA's catalog text is boilerplate, so it never replaces one
    if new["source"] != "CISA KEV" or old["source"] == "CISA KEV":
        if new["published"] >= (old.get("text_at") or old["published"]):
            old["headline"], old["summary"], old["text_at"] = new["headline"], new["summary"], new["published"]
            for k in ("proven", "source_title", "text_marks", "reread"):  # these describe the text, so they move with it
                old.pop(k, None)
                if k in new:
                    old[k] = new[k]
            if old["url"] != new["url"]:  # link to the story the text came from; the earlier one stays in `also` and the timeline
                first = {"source": old["source"], "url": old["url"]}
                old["source"], old["url"] = new["source"], new["url"]
                old["also"] = [a for a in old.get("also") or [] if a["source"] != new["source"]]
                if first["source"] not in (new["source"], "CISA KEV"):
                    old["also"].append(first)


def days_apart(a, b):
    day = lambda c: dt.date.fromisoformat(c["published"][:10])
    return abs((day(a) - day(b)).days)


def merge_incident(old, new):
    """Folds a newer story about the same breach or campaign into the first card. The newest report also decides the rating."""
    newest = new["published"] >= (old.get("text_at") or old["published"])
    merge(old, new)
    if newest:
        old["ai_severity"] = new.get("ai_severity") or new["severity"]
        if not old.get("thread"):  # a card that follows one CVE stays a vulnerability card
            old["category"] = new["category"]
        old.pop("reason", None)
        if new.get("reason"):
            old["reason"] = new["reason"]


def merge_all(cards):
    """Joins cards about the same CVE. The card readers already have stays, so its link keeps working.
    Safe to run every time: joined cards stay joined."""
    out, by_cve = [], {}
    for c in sorted(cards, key=lambda c: (c["added"], c["published"])):
        key = thread_key(c)
        if key:
            c["thread"] = key
            if key in by_cve:
                merge(by_cve[key], c)
                if c.get("exploited") or c["source"] == "CISA KEV":
                    bump(by_cve[key], activity(c))
                continue
            by_cve[key] = c
        elif c.get("category") == "Vulnerability" and not c.get("roundup") and not ROUNDUP.search(c["headline"]) and 2 <= len(c.get("cves") or []) < 6 and all(v in by_cve for v in c["cves"]):
            for v in c["cves"]:  # (6 is the most CVEs a card lists, so a 6 may be hiding more)
                add_story(by_cve[v], c)
            continue
        out.append(c)
    return fold_catalog(out)


def fold_catalog(cards):
    """CISA lists every bug separately. When a news card already covers one of them together with its own
    attacked bug from the same vendor, CISA's bare entry joins that card instead of repeating it."""
    out = []
    for k in cards:
        v = k.get("thread")
        host = None
        if v and k["source"] == "CISA KEV":
            host = next((c for c in cards if c is not k and c["source"] != "CISA KEV" and c.get("thread") and v in c["cves"]
                         and vendor((c.get("cve_info") or {}).get(v)) and same_vendor(c, v)
                         and ((c.get("cve_info") or {}).get(c["thread"]) or {}).get("kev")), None)
        if host:
            host["merged"] = list(dict.fromkeys((host.get("merged") or []) + [k["id"]] + (k.get("merged") or [])))
        else:
            out.append(k)
    return out


def add_story(card, story):
    """Adds a story covering several bugs to one bug's card: a timeline entry, without replacing the card's text."""
    card.setdefault("stories", [_story(card)])
    if all(s["url"] != story["url"] for s in card["stories"]):
        card["stories"] = sorted(card["stories"] + [_story(story)], key=lambda s: s["at"])
    card["merged"] = list(dict.fromkeys((card.get("merged") or []) + [story["id"]] + (story.get("merged") or [])))


def bump(card, at):
    """Moves a card back up the feed, for real developments only (not another outlet repeating the story)."""
    if at > activity(card):
        card["updated"] = at


def _day(iso):
    d = dt.date.fromisoformat(iso[:10])
    return f"{d:%b} {d.day}"


def timeline(card):
    """Dated events for the card's CVE, oldest first. Every entry comes from an official record or a linked story."""
    key = card.get("thread")
    if not key and len(card.get("stories") or []) < 2:
        return []
    info = (card.get("cve_info") or {}).get(key, {})
    events = []
    if info.get("disclosed"):
        events.append({"at": info["disclosed"], "type": "disclosed", "text": "CVE published"})
    if info.get("kev") and info.get("kev_added"):
        due = f", federal patch deadline {_day(info['due'])}" if info.get("due") else ""
        events.append({"at": info["kev_added"], "type": "kev", "text": f"CISA confirmed attacks{due}"})
    if info.get("ransomware_seen"):
        events.append({"at": info["ransomware_seen"], "type": "ransomware", "text": "CISA linked it to ransomware"})
    if info.get("jump"):
        j = info["jump"]
        events.append({"at": j["at"][:10], "type": "epss", "text": f"Exploit odds jumped from {rules.pct(j['from'])} to {rules.pct(j.get('to') or info['epss'])}"})
    ex = card.get("exploited")
    for s in card.get("stories") or [_story(card)]:
        if s["source"] == "CISA KEV":
            continue
        if not key and any(e["text"] == s["headline"] for e in events):  # another outlet, nothing new
            continue
        e = {"at": s["at"][:10], "type": "story", "text": re.sub(r"\s+", " ", s["headline"]), "source": s["source"], "url": s["url"]}
        if ex and ex.get("url") == s["url"]:
            e["type"] = "exploited"
        events.append(e)
    order = {"disclosed": 0, "story": 1, "exploited": 2, "epss": 3, "kev": 4, "ransomware": 5}
    return sorted(events, key=lambda e: (e["at"], order[e["type"]]))
