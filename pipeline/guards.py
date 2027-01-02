"""Checks made by code, not by AI, on every card before it is published."""

import re

import threads

NUMBER_WORDS = {w: str(n) for n, w in enumerate(
    "one two three four five six seven eight nine ten eleven twelve".split(), 1)}
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
# capitalized words that say nothing about which incident a story is about
COMMON = set("""the a an and or but in on at to of for from with by as is are was were it its this that these those they he she his her
after before while when users user customers customer company companies attackers attacker hackers hacker data breach security
says said no not all some more most over about up may could microsoft google windows linux apple github cloud us uk u.s u.k
united states american european federal cisa fbi monday tuesday wednesday thursday friday saturday sunday january february march
april june july august september october november december ai api cve cvss kev researchers names social administrators
organizations defenders affected attack attacks critical patch update""".split())


def unsupported(card_text, article):
    """Numbers and CVE IDs in a card that its article doesn't contain. Years are left out: articles often imply them."""
    plain = article.replace(",", "")
    have = set(re.findall(r"\d+(?:\.\d+)*", plain))
    low = plain.lower()
    have |= {n for w, n in NUMBER_WORDS.items() if re.search(rf"\b{w}\b", low)}
    out = [v for v in dict.fromkeys(CVE.findall(card_text)) if v not in article]
    for n in dict.fromkeys(re.findall(r"(?<![\w.])\d[\d,]*(?:\.\d+)*", CVE.sub("", card_text))):
        bare = n.replace(",", "")
        if re.fullmatch(r"20\d\d", bare) or bare in have or any(h.startswith(bare + ".") for h in have):
            continue
        out.append(n)
    return out


# the AI talking about its own source instead of the news
ABOUT_SOURCE = re.compile(r"\b(?:source text|article text|the (?:brief|short|provided|supplied) (?:text|excerpt|article)|excerpt (?:gives|says|does)|"
                          r"the (?:article|text|excerpt) (?:gives|does not|doesn't|provides|names no|has no))\b", re.I)
ACCORDING = re.compile(r",? according to the (?:article|text|excerpt|story),?", re.I)


def plain(summary):
    """The summary without remarks about its source text. Kept as it is if nothing else would be left."""
    out = ACCORDING.sub("", summary)
    kept = [s for s in re.split(r"(?<=[a-z0-9)\"][.!?]) +(?=[A-Z0-9])", out) if not ABOUT_SOURCE.search(s)]
    out = " ".join(kept).strip()
    return out[:1].upper() + out[1:] if out else summary


# a sentence ends at . ! or ?, perhaps inside a closing quote or bracket, before a capital, digit or opening quote
SENTENCE_END = re.compile("(?:(?<=[a-z0-9)%][.!?])|(?<=[.!?][\"\u201d')\\]])) +(?=[\"\u201c(']?[A-Z0-9])")


ABBREVIATION = re.compile(r"(?:\b(?:U\.S|U\.K|U\.N|E\.U|Mr|Ms|Mrs|Dr|Gen|Sen|Rep|St|Inc|Corp|Ltd|Co|No|vs|e\.g|i\.e|a\.m|p\.m)|\b[A-Z])\.$")


def sentences(text):
    out = []
    for piece in (s for s in SENTENCE_END.split(text or "") if s.strip()):
        if out and ABBREVIATION.search(out[-1]):
            out[-1] += " " + piece  # "the U.S. Army" is one sentence
        else:
            out.append(piece)
    return out


HEDGE = re.compile(r"\b(?:may|might|could|suspect\w*|alleg\w*|reported(?:ly)?|claim\w*|potential(?:ly)?|possibl[ey]|likely|believed|appears?|"
                   r"accus\w*|expected|planned|consider\w*|up to|at least)\b", re.I)


DROPPED_CAUTION = "drops the article's caution"  # a word match only, so the checker gets to look again


def unproven(claim, quotes, title=""):
    """Why the article sentences cited for a claim don't carry it, or "" if code finds nothing wrong."""
    if not quotes:
        return "no sentence in the article supports it"
    if bad := unsupported(claim, f"{title} {' '.join(quotes)}"):
        return f"not in the cited sentences: {', '.join(bad)}"
    if all(HEDGE.search(q) for q in quotes) and not HEDGE.search(claim):
        return DROPPED_CAUTION
    return ""


def names(card):
    """The distinctive names in a card: companies, products, groups and people."""
    text = f"{card['headline']}. {card['summary']}"
    return {w.lower().strip(".'") for w in re.findall(r"\b[A-Z][\w.&'-]{2,}|\b[a-z]+[A-Z]\w+|\b[a-z]+\.(?:io|com|net|org)\b", text)
            if w.lower().strip(".'") not in COMMON and not w.startswith("CVE-")}


def same_incident_candidates(card, cards, days=10, most=6):
    """Earlier cards that might be about the same incident: they share a name that few other cards use."""
    mine_key, my_cves = threads.thread_key(card), set(card.get("cves") or [])
    all_names = {c["id"]: names(c) for c in cards}
    mine = names(card)
    used = {}
    for found in all_names.values():
        for n in found:
            used[n] = used.get(n, 0) + 1
    scored = []
    for c in cards:
        if c["id"] == card["id"] or c["source"] == "CISA KEV":
            continue
        if threads.days_apart(card, c) > days:
            continue
        key = threads.thread_key(c)
        if mine_key or key:  # one CVE's stories are joined by that CVE; also ask about a story naming it among others
            if not (mine_key and key) and my_cves & set(c.get("cves") or []):
                scored.append((1.0, c))
            continue
        shared = [n for n in mine & all_names[c["id"]] if used[n] <= 12]
        score = sum(1 / used[n] for n in shared)
        if shared and score >= 0.12:
            scored.append((score, c))
    return [c for _, c in sorted(scored, key=lambda s: -s[0])[:most]]


def problems(cards):
    """What a reader would notice in the finished list. Returns [(card id, what is wrong)]."""
    out, heads = [], {}
    for c in cards:
        key = re.sub(r"\W+", " ", c["headline"].lower()).strip()
        if key in heads:
            out.append((c["id"], f"same headline as {heads[key]}"))
        heads.setdefault(key, c["id"])
        if not c["summary"].rstrip().endswith((".", "!", "?", '"', "”", ")")):
            out.append((c["id"], "summary stops mid-sentence"))
        if ABOUT_SOURCE.search(c["summary"]) or ACCORDING.search(c["summary"]):
            out.append((c["id"], "summary talks about its source text"))
        if c.get("rated_by") == "rules" and "no known attacks" in (c.get("why") or []) and re.search(
                r"actively exploited|exploited in (?:the wild|attacks)|zero-day exploited", c["headline"], re.I):
            out.append((c["id"], "headline says exploited, rating says no known attacks"))
    return out
