"""Fixed rules, no AI: how vulnerabilities are rated and ranked, and what the official CVE record says.

Everything here is a plain function of its inputs, so the same facts always give the same
answer and tests/ can check it without the network.
"""

import datetime as dt
import re
from urllib.parse import urlparse

LEVELS = {"info": 1, "high": 2, "critical": 3}
EPSS_LIKELY = 0.5     # exploitation in the next 30 days is more likely than not
EPSS_ELEVATED = 0.1


# ---------- severity ----------

def score(info):
    """NVD's CVSS score, or the vendor's own score while NVD hasn't published one."""
    return info.get("cvss") if info.get("cvss") is not None else info.get("cna_cvss")


def no_login(info):
    """True when the CVSS vector says anyone on the network can attack it: no login, no victim click."""
    v = info.get("vector") or ""
    return all(p in v for p in ("AV:N", "PR:N", "UI:N"))


def pct(p):
    return f"{p * 100:.1f}%" if p < 0.01 else f"{round(p * 100)}%"


def rate_cve(info, reported_by=None, suspected=False):
    """(severity, reasons) for one CVE. reported_by: the outlet reporting attacks that CISA hasn't confirmed.
    suspected: that report says attacks are likely but unconfirmed. They count the same, and are labelled as such."""
    cvss, epss = score(info), info.get("epss") or 0
    exploited = bool(info.get("kev") or reported_by)
    remote = no_login(info)
    if exploited and (((cvss or 0) >= 9 and remote) or info.get("ransomware") or (epss >= EPSS_LIKELY and (cvss or 0) >= 7)):
        sev = "critical"
    elif (cvss or 0) >= 9 and remote and epss >= EPSS_LIKELY:
        sev = "critical"
    elif exploited or (cvss or 0) >= 7 or epss >= EPSS_ELEVATED or cvss is None:
        sev = "high"
    else:
        sev = "info"

    why = []
    if info.get("kev"):
        why.append("exploited (CISA)")
    elif reported_by:
        why.append(f"attacks suspected ({reported_by})" if suspected else f"exploited (reported by {reported_by})")
    if info.get("ransomware"):
        why.append("used in ransomware")
    if cvss is not None:
        why.append(f"CVSS {cvss:.1f}")
    if remote:
        why.append("no login needed")
    if epss >= EPSS_ELEVATED:
        why.append(f"{pct(epss)} exploit odds")
    if not exploited:
        why.append("no known attacks")
    if cvss is None:
        why.append("not scored yet")
    return sev, why


# court cases, arrests and sanctions are news to read, never something to act on today
COURT = re.compile(r"\b(sentenced|jailed|imprisoned|in prison|pleads? guilty|convicted|indicted|extradited|arrested|sanctions?|"
                   r"(?:gets?|given|faces?) (?:up to )?\w+ (?:months|years))\b", re.I)


def rate_card(card):
    """Sets card["severity"] and card["why"]. Vulnerability stories with a CVE are rated by the rules above.
    Everything else keeps the AI's rating (card["ai_severity"]), with two limits."""
    ai = card.setdefault("ai_severity", card.get("severity", "info"))
    if card.get("category") != "Vulnerability":  # only a vulnerability can be exploited; a breach or malware story has no such tag
        card.pop("exploited", None)
    cves, infos = card.get("cves") or [], card.get("cve_info") or {}
    if card.get("category") == "Vulnerability" and cves:
        lead = card.get("thread") or max(cves, key=lambda v: (score(infos.get(v, {})) or 0))
        rated = []
        for v in [card["thread"]] if card.get("thread") in cves else cves:  # a living card is about one CVE
            ex = (card.get("exploited") or {}) if v == lead else {}
            sev, why = rate_cve(infos.get(v, {}), ex.get("by"), ex.get("state") == "suspected")
            rated.append((LEVELS[sev], infos.get(v, {}).get("epss") or 0, v, sev, why))
        _, _, v, sev, why = max(rated, key=lambda r: r[:2])
        card["severity"], card["why"], card["rated_by"] = sev, ([v] if len(rated) > 1 else []) + why, "rules"
        return
    sev = ai
    if card.get("category") in ("Policy", "Research") or COURT.search(card.get("headline", "")):
        sev = "info"
    card["severity"], card["rated_by"] = sev, "ai"
    card["why"] = [card["reason"]] if card.get("reason") and sev == ai else []


# ---------- is it being attacked? ----------

ATTACKED = re.compile(
    r"exploited (?:in|by|as)\b|actively exploit|active(?:ly)? (?:exploitation|attack)|under (?:active )?attack|being exploited|"
    r"exploitation in the wild|(?:attackers?|hackers?|threat actors?|gangs?|groups?) (?:have |are |actively )*exploit(?:ed|ing)\b|hackers exploit\b|zero-day exploited", re.I)
NOT_ATTACKED = re.compile(r"\b(?:no|not|without|unaware|never|could|may|might|if|before)\b[^.]{0,60}(?:exploit|attack)", re.I)


HEDGED = re.compile(r"suspected (?:attack|exploit)|exploitation (?:is )?suspected|unconfirmed|cannot be confirmed|reportedly being exploited", re.I)


def attack_state(text):
    """"yes", "suspected" or "no": whether a brief says attacks are happening. Used when the AI's own answer is missing."""
    hit = any(ATTACKED.search(s) and not NOT_ATTACKED.search(s) for s in re.split(r"(?<=[.!?;])\s+", text or ""))
    return "no" if not hit else "suspected" if HEDGED.search(text) else "yes"


# ---------- the official CVE record (CVE.org) ----------

NO_VERSION = {"", "*", "-", "n/a", "unspecified", "unknown", "0", "none"}


def _ver(v, limit=60):
    v = " ".join(str(v or "").split())
    if len(v) > limit:  # cut at a word, and show that it was cut
        v = v[:limit].rsplit(" ", 1)[0] + "…"
    return "" if v.lower() in NO_VERSION else v


def _versions(entry):
    """(affected ranges, fixed versions) for one product. A fix is only what the record itself states."""
    affected, fixed = [], []
    default = entry.get("defaultStatus")
    for v in entry.get("versions") or []:
        if v.get("versionType") == "git":  # commit hashes don't help a reader
            continue
        start, below, upto = _ver(v.get("version")), _ver(v.get("lessThan")), _ver(v.get("lessThanOrEqual"))
        if v.get("status") == "affected":
            if below:
                affected.append(f"{start} to before {below}" if start and start != below else f"before {below}")
                fixed.append(below)
            elif upto:
                affected.append(f"{start} to {upto}" if start and start != upto else f"{upto} and earlier")
            elif start:
                affected.append(f"{start} onwards" if default == "affected" else start)
        elif v.get("status") == "unaffected" and default == "affected" and start:
            fixed.append(start)
    return affected, fixed


def _uniq(items):
    return list(dict.fromkeys(i for i in items if i))


def _some(items, n):
    items = _uniq(items)
    return ", ".join(items[:n]) + (f" and {len(items) - n} more" if len(items) > n else "")


def _short(products):
    """One line each for the card: what's affected, and the fixed version (None when the record doesn't say)."""
    first = products[0]
    if len(products) == 1:
        versions = _some(first["affected"], 4)
        return f"{first['name']}{' ' + versions if versions else ''}", _some(first["fixed"], 4) or None
    n = len(products) - 1
    fixes = {tuple(_uniq(p["fixed"])) for p in products if p["fixed"]}
    fixed = None if not fixes else _some(list(next(iter(fixes))), 4) if len(fixes) == 1 else "Depends on the product"
    return f"{first['name']} and {n} more product{'s' if n > 1 else ''}", fixed


def _advisory(refs, vendors):
    """The vendor's advisory: one tagged as such, or a link on the vendor's own site."""
    ok = [r for r in refs if re.match(r"https?://", str(r.get("url", "")), re.I)]
    for r in ok:
        if "vendor-advisory" in (r.get("tags") or []):
            return r["url"]
    names = [re.sub(r"[^a-z0-9]", "", v.lower()) for v in vendors]
    for r in ok:
        host = re.sub(r"[^a-z0-9]", "", (urlparse(r["url"]).hostname or "").lower())
        if any(len(n) >= 3 and n in host for n in names):
            return r["url"]
    return None


def parse_record(record):
    """The facts Intel60 shows from a CVE.org record. Anything the record doesn't state is left out."""
    cna = (record.get("containers") or {}).get("cna") or {}
    adps = (record.get("containers") or {}).get("adp") or []
    out = {}
    published = (record.get("cveMetadata") or {}).get("datePublished")
    if published:
        out["disclosed"] = published[:10]

    products, vendors = {}, []
    for e in cna.get("affected") or []:
        vendor, name = _ver(e.get("vendor")), _ver(e.get("product"), 120) or _ver(e.get("packageName"))
        if vendor:
            vendors.append(vendor)
        affected, fixed = _versions(e)
        if name:
            p = products.setdefault(name, {"name": name, "affected": [], "fixed": []})
            p["affected"] += affected
            p["fixed"] += fixed
    vendors = _uniq(vendors)
    if vendors:
        out["vendor"] = vendors[0]
    if products:
        out["product_count"] = len(products)
        out["products"] = [{"name": p["name"], "affected": _uniq(p["affected"])[:6], "fixed": _uniq(p["fixed"])[:6]}
                           for p in list(products.values())[:6]]

        out["affects"], fixed_in = _short(list(products.values()))
        if fixed_in:
            out["fixed_in"] = fixed_in

    text = "\n".join(s.get("value", "") for s in cna.get("solutions") or [] if str(s.get("lang", "en")).startswith("en"))
    text = "; ".join(filter(None, (" ".join(re.sub(r"<[^>]+>", " ", line).split()) for line in text.splitlines())))
    if text:
        out["solution"] = text if len(text) <= 300 else text[:300].rsplit(" ", 1)[0] + "…"
    advisory = _advisory(cna.get("references") or [], vendors)
    if advisory:
        out["advisory"] = advisory

    for box in [cna, *adps]:
        for m in box.get("metrics") or []:
            data = next((m[k] for k in ("cvssV3_1", "cvssV4_0", "cvssV3_0") if isinstance(m.get(k), dict)), None)
            if data and data.get("baseScore") is not None:
                out.setdefault("cna_cvss", float(data["baseScore"]))
                out.setdefault("vector", data.get("vectorString") or "")
    return out


# ---------- patch first ----------

def patch_first(cves, names, since):
    """Splits this week's CVEs into (rank these, old bugs back in the news).
    A CVE is ranked when something about it is new since `since`: CISA added it to KEV, it was disclosed
    (news often trails disclosure, so 90 days counts), or its exploit odds jumped."""
    recent = (dt.date.fromisoformat(since) - dt.timedelta(days=83)).isoformat()  # since is 7 days back: 90 in all

    def fresh(i):
        return ((i.get("kev_added") or "") >= since or (i.get("disclosed") or "") >= recent
                or ((i.get("jump") or {}).get("at") or "")[:10] >= since)

    def key(v):
        i = cves[v]
        return (not i.get("kev"), -LEVELS[rate_cve(i)[0]], -(i.get("epss") or 0), -(score(i) or 0), v)

    ranked = sorted(names, key=key)
    return [v for v in ranked if fresh(cves[v])], [v for v in ranked if not fresh(cves[v])]
