# Intel60

**Cybersecurity news in 60 words.** Intel60 turns the day's security news into swipeable cards for SOC analysts: what happened, who's affected, and what defenders should do, rated by severity and enriched with vulnerability data.

**[Open the app →](https://intel60.app/)** (on a phone, use Add to Home Screen to install it)

<p align="center">
  <img src="assets/critical.png" width="250" alt="A critical-severity card about an unauthenticated RCE">
  &nbsp;
  <img src="assets/cve.png" width="250" alt="A high-severity card with CVSS, EPSS and Exploited badges">
  &nbsp;
  <img src="assets/divider.png" width="250" alt="The divider screen between today's and yesterday's stories">
</p>

## What it does

- **Reads the security press for you.** Every 30 minutes it checks 8 sources (BleepingComputer, The Hacker News, SecurityWeek, Krebs on Security, Dark Reading, The Record, CyberScoop, SANS ISC) plus CISA's Known Exploited Vulnerabilities catalog.
- **Writes a 60-word card per story.** An LLM (Claude Haiku 5.5) writes the headline and summary, assigns a category, and merges duplicate coverage when several outlets report the same incident.
- **Ratings you can check.** Vulnerabilities are rated by fixed rules in `pipeline/rules.py` (CISA KEV, CVSS, EPSS, whether a login is needed), not by the AI, and every card says why. Stories without a CVE are rated by the AI and labelled as such.
- **One living card per vulnerability.** New reports about a bug update its card and timeline (published, exploit odds jumped, CISA confirmed attacks) instead of adding another card.
- **Does it affect me?** Affected versions, fixed versions and the vendor advisory come from the official CVE.org record, never from the AI. When the record doesn't state a fix, the app says so.
- **For you.** Pick the vendors you run and the app opens on what needs you now, with everything else set aside. Mark items done; they return only if something new happens.
- **Adds vulnerability context.** Cards that mention CVEs show the CVSS score (NVD), the probability of exploitation in the next 30 days (FIRST EPSS), and an **Exploited** tag for CVEs on CISA's KEV list. Stories describing attacks are tagged with up to 2 **MITRE ATT&CK** techniques, which the AI picks from a fixed list of real IDs and which link to MITRE's pages.
- **Alerts you choose.** Readers turn on web push notifications and pick what they want: critical stories, newly exploited vulnerabilities, exploit risk jumps, trending stories (3+ outlets) or stories about their watchlist vendors, as they happen or as a morning summary. No account or email: only an anonymous device subscription is stored, in a Cloudflare Worker.
- **A page for every story and CVE.** Static story pages and CVE pages (NVD description, CVSS, EPSS, KEV status and every related story), plus a sitemap, so search engines can find them and shared links preview with their own headline.
- **Personal and shareable.** Each reader can set a private **My watchlist** (vendors and products, stored only on their device) to get a filtered feed with ★ tags, and every card has a share button that links to that story's page.
- **Patch first.** A [ranked list](https://intel60.app/patch) of what's new or newly dangerous this week in the order to fix it: exploited (CISA KEV) first, then by rating, then by EPSS. Old bugs that are only back in the news are listed separately. The top 5 also lead the Deadlines tab.
- **Exploit risk jumps.** Every 6 hours EPSS scores are refreshed for every CVE in the feed. When one rises 20 points or more since the story broke, the CVE is marked ↑ and readers who chose that alert get a notification, often before attacks are confirmed.
- **Patch deadlines.** A Deadlines tab lists every vulnerability CISA added to its exploited catalog in the last 30 days, with a countdown to the federal patch date, linked to the matching card.
- **Trends.** A Trends tab shows the past 7 days at a glance: stories per day by severity, the most-mentioned vendors (tap one to filter the feed) and the category split.
- **Explain mode.** Key terms in summaries (RCE, zero-day, KEV, lateral movement and more) get a dotted underline; tap one for a plain-English definition. It can be switched off in the info menu.
- **Search, dates and trending.** Search by vendor, keyword or CVE; filter by Today, last 3 or 7 days, or a specific date; and a Trending filter ranks stories by how many outlets covered them, with a "Most covered this week" list in Trends.
- **Works like an app.** Installable progressive web app with offline support, one card per screen, Today/Yesterday grouping, severity filters, and text that resizes so every story fits.

## How it works

**[See the step-by-step visual guide →](https://intel60.app/workflow.html)**

```mermaid
flowchart TD
    T[cron-job.org timer<br/>every 30 min] --> A[GitHub Actions run]
    A --> F[Fetch 8 RSS feeds<br/>+ CISA KEV]
    F --> X[Filter: seen before, older than 48h,<br/>ads and webinars]
    X --> L[Claude Haiku: summary of up to 70 words,<br/>severity, category, duplicate check;<br/>Claude Sonnet: source sentence for every claim]
    L --> E[Enrich CVEs: NVD description and CVSS,<br/>FIRST EPSS, CISA KEV]
    E --> J[(docs/cards.json)]
    J --> S[Story and CVE pages<br/>+ sitemap]
    S --> P[GitHub Pages<br/>website and app]
    P --> N[Web push alerts matched<br/>to each reader's choices]
    W[(Cloudflare Worker:<br/>alert subscriptions)] --> N
    A -. failures, feed outages,<br/>spending reports .-> O[Private owner<br/>alert channel]
    P --> U[Readers' phones and laptops]
    N --> U
```

The AI runs once per story, never per reader: every phone downloads the same `cards.json`, so the cost is the same for 1 reader or 1,000. A run with no new stories makes no AI calls.

## Engineering notes

Problems I hit while running Intel60, and how I handled them:

- **The free AI provider was shut down.** The project originally used GitHub Models' free tier, which GitHub retired in July 2026. Its endpoint started returning a plain `200 OK` instead of JSON, so every run "succeeded" with zero cards. I added logging of the raw response to find the cause, then moved summaries to the Anthropic API (about $3–5/month).
- **GitHub's scheduler was unreliable.** On a new repo, the `cron` trigger ran every 4–7 hours instead of every 30 minutes. An external timer (cron-job.org) now calls the `workflow_dispatch` API with a fine-grained token scoped to this one repo; GitHub's own schedule stays on as a backup.
- **Overlapping runs clashed.** When two runs queued back to back, the second checked out a stale commit and failed to push. Each run now checks out the latest `main`, and if two runs' card updates still clash, the newer run's cards win.
- **A government feed blocked automated requests.** CISA's advisories RSS returned 403 from GitHub's runners, so it was replaced with CyberScoop and SANS ISC; CISA's KEV catalog (JSON) still works and still feeds the app.
- **Silent failures.** Monitoring alerts the owner, on a separate private channel, when a run fails or recovers, when AI calls fail (for example, out of credit), when a feed has been down for about 3 hours, and when spending passes a budget. A weekly report shows spending so far this month.

## Tech stack

Python (requests, feedparser, pywebpush) · GitHub Actions · GitHub Pages · Cloudflare Workers + KV · Web Push (VAPID) · Anthropic API (Claude Haiku 5.5 and Sonnet 5.6) · NVD API · FIRST EPSS API · CISA KEV · ntfy (owner alerts) · vanilla HTML/CSS/JS progressive web app with a service worker for offline use

## Project structure

| Path | What it is |
|---|---|
| `pipeline/brief.py` | The pipeline: fetch, filter, summarize, enrich CVEs, alert, write cards |
| `pipeline/rules.py` | Fixed rules: severity, patch order, and reading official CVE records |
| `pipeline/threads.py` | Living cards: joins stories about the same CVE and builds the timeline |
| `tests/` | Checks for those rules, run before every update |
| `pipeline/pages.py` | Writes a static page per story and per CVE, the CVE index, the Patch first page, `sitemap.xml` and `robots.txt` |
| `pipeline/attack.py` | The MITRE ATT&CK techniques the AI may tag stories with |
| `pipeline/push.py` | Sends web push alerts after each deploy, matched to each subscriber's choices |
| `pipeline/config.py` | Feeds, watchlist, filters, alert and budget settings |
| `pipeline/state.json` | Stories already processed, feed health, monthly usage |
| `worker/` | Cloudflare Worker that stores alert subscriptions (anonymous device codes and choices) |
| `docs/index.html` | The web app |
| `docs/sw.js` | Offline support and automatic app updates |
| `docs/workflow.html` | Visual guide to how the pipeline works |
| `docs/cards.json` | Current cards (written by the pipeline) |
| `docs/deadlines.json` | Recent CISA KEV additions and their patch deadlines (written by the pipeline) |
| `.github/workflows/update.yml` | Runs the pipeline, commits cards, deploys Pages, reports failures |

## Run your own copy

1. **Fork or copy this repo.** The default branch must be `main`.
2. **Add secrets** (Settings > Secrets and variables > Actions):
   - `ANTHROPIC_API_KEY`: from console.anthropic.com. Add about $5 of credit and set a spend limit.
   - `NTFY_TOPIC`: a hard-to-guess topic name for reader alerts, for example `intel60-7f3k9q2m8x`. Anyone who knows an ntfy.sh topic name can read and post to it, so treat it like a password.
   - `NTFY_ADMIN_TOPIC` (optional): a second, private topic for failure alerts and spending reports.
3. **Add a variable** `AI_PROVIDER` = `anthropic`. Set it to `gemini` and add `GEMINI_API_KEY` to use Google's free tier instead.
4. **Allow the workflow to push:** Settings > Actions > General > Workflow permissions > Read and write.
5. **Turn on Pages:** Settings > Pages > Source: GitHub Actions.
6. **Run it:** Actions > Update Intel60 > Run workflow. The first run summarizes the 15 newest stories and sends no alerts.
7. **Optional, recommended:** set up an external 30-minute timer. Send `POST https://api.github.com/repos/<owner>/<repo>/actions/workflows/update.yml/dispatches` with the body `{"ref":"main","inputs":{"source":"timer"}}`, the headers `Authorization: Bearer <token>`, `Accept: application/vnd.github+json` and `X-GitHub-Api-Version: 2022-11-28`, and a fine-grained token limited to the repo with Actions read and write.

Everything else, including feeds, watchlist, quiet hours, morning brief time, alert caps and budget, is in `pipeline/config.py`. To change how stories are written or rated, edit `SYSTEM_PROMPT` in `pipeline/brief.py`.

## Costs

| Part | Cost |
|---|---|
| Claude Haiku 5.5 writes the cards, Claude Sonnet 5.6 checks each one against its article | about $5–6/month |
| GitHub Actions and Pages (public repo) | Free |
| ntfy.sh, cron-job.org, NVD, EPSS, CISA KEV, RSS feeds | Free |

---

Built by Kushal Mankar with AI-assisted development (Claude Code).

Released under the [MIT License](LICENSE).
