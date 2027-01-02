"""Intel60 settings. Edit this file to change sources, filters and alerts."""

# News sources (name, RSS URL)
FEEDS = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("SecurityWeek", "https://www.securityweek.com/feed/"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml"),
    ("The Record", "https://therecord.media/feed"),
    ("CyberScoop", "https://cyberscoop.com/feed/"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed_full.xml"),
]

# CISA Known Exploited Vulnerabilities catalog (JSON)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Titles matching any of these are dropped before the AI sees them (saves money)
EXCLUDE_PATTERNS = [
    r"\bwebinar\b", r"\bsponsored\b", r"\bpodcast\b", r"\bdeals?\b.*\boff\b",
    r"\d+% off", r"\bweek in review\b", r"\bweekly recap\b", r"\bon-demand\b",
    r"\bwhitepaper\b", r"\bgiveaway\b", r"\bin other news\b", r"\bthreatsday\b", r"\byear[- ]in[- ]review\b", r"\bstories of 20\d\d\b",
]

# Stories mentioning these get a watchlist tag. High-severity matches also push a notification.
WATCHLIST = [
    "Microsoft 365", "Entra", "Exchange", "Google Workspace", "Chromebook",
    "K-12", "school district", "PowerSchool", "Fortinet", "FortiGate",
    "Palo Alto", "Cisco", "Ivanti", "Citrix", "SonicWall", "AWS",
]

# AI provider: "github" (free, no key), "gemini" (free key) or "anthropic" (paid, ~$3-5/month).
# Can also be set without editing code via the AI_PROVIDER repository variable.
AI_PROVIDER = "github"
MODELS = {
    "github": "openai/gpt-4o-mini",          # GitHub Models, uses the Actions token
    "gemini": "gemini-2.5-flash-lite",       # needs GEMINI_API_KEY secret
    "anthropic": "claude-haiku-5-5",         # needs ANTHROPIC_API_KEY secret
}
# USD per million tokens (input, output), used for the cost shown in the app
PRICES = {"openai/gpt-4o-mini": (0, 0), "gemini-2.5-flash-lite": (0, 0),
          "claude-haiku-5-5": (0.10, 0.50), "claude-sonnet-5-6": (2.00, 10.00)}
# Fact check (anthropic only): a second model compares every new card with its article before it is published.
# Once the month's spend passes FACT_CHECK_SWITCH_USD, the cheaper model checks for the rest of the month.
FACT_CHECK_MODEL = "claude-sonnet-5-6"
FACT_CHECK_CHEAP_MODEL = "claude-haiku-5-5"
FACT_CHECK_SWITCH_USD = 6.50
CALL_DELAY_SECONDS = 5    # pause between AI calls to stay under free-tier per-minute limits
BATCH_SIZE = 8            # stories per API call
MAX_TEXT_CHARS = 1200     # article text sent per story
FETCH_ARTICLES = True     # read each new story's full article page, not just the short RSS excerpt
ARTICLE_CHARS = 6000      # full-article text sent per story (~1,000 words); the RSS excerpt is the fallback
ARTICLE_TIMEOUT = 15      # seconds per article page
MAX_PER_RUN = 60          # safety cap on stories processed per run

# Story selection
MAX_ITEM_AGE_HOURS = 48   # ignore older stories
FIRST_RUN_ITEMS = 15      # on the very first run, only summarize this many

# Card retention in the app
RETENTION_DAYS = 14
MAX_CARDS = 300

# Notifications
TIMEZONE = "America/New_York"
NOTIFY_MAX_PER_RUN = 4    # extra critical stories are grouped into one alert
TEAMS_ALL_STORIES = True  # Teams chat gets each new story in TEAMS_CATEGORIES (any severity); ntfy stays critical + watchlist
TEAMS_CATEGORIES = ("Vulnerability", "Breach")  # categories posted to Teams; None posts every category
TEAMS_MAX_PER_RUN = 10    # cap on story cards per run in Teams; the rest are grouped into one summary card
TRENDING_SOURCES = 3      # a story is trending once this many outlets cover it (matches the app's badge)
QUIET_HOURS = (23, 6)     # 11pm to 6am: alerts arrive silently
DIGEST_HOUR = 7           # morning summary notification (local hour); None to disable

# CVE details: CVSS from NVD, exploit probability from FIRST EPSS, KEV status from CISA
CVE_LOOKUPS_PER_RUN = 12  # NVD allows ~5 requests per 30 seconds without a key
CVE_RECHECK_HOURS = 6     # new CVEs often have no score yet; check again after this long
CVE_RECHECK_DAYS = 7      # stop rechecking cards older than this
DEADLINE_WINDOW_DAYS = 30 # patch-deadline tracker: KEV additions from this many days back
RECORDS_PER_RUN = 150     # official CVE.org records (versions, fixes, advisories) fetched per run; no key needed
RECORD_RECHECK_HOURS = 12 # look again while a record has no fix yet, for cards from the last CVE_RECHECK_DAYS
EPSS_REFRESH_HOURS = 6    # refresh exploit probabilities (FIRST publishes new scores daily)
EPSS_JUMP = 0.20          # alert when a CVE's EPSS rises this much (20 points) above its first score
PATCH_FIRST_DAYS = 7      # the Patch first list ranks CVEs in stories from this many days back

# Owner alerts (sent to the NTFY_ADMIN_TOPIC secret, never to readers' topic)
FEED_DOWN_AFTER_RUNS = 6  # alert when a feed has failed this many runs in a row (~3 hours)

# Spending reports to the owner (admin topic). Readers never see costs.
COST_REPORT_WEEKDAY = 0   # weekly month-to-date report: 0 = Monday; None to disable
COST_REPORT_HOUR = 9      # local hour for the weekly report
BUDGET_ALERT_USD = 7.00   # alert once a month when estimated AI spend passes this; None to disable

# Renewal reminders (admin channel): (what, expiry date YYYY-MM-DD, how to renew).
# When you renew something, update its date here so the reminders move with it.
RENEWALS = [
    ("Anthropic API key", "2027-05-31",
     "console.anthropic.com > API Keys > Create Key, then update the ANTHROPIC_API_KEY repo secret "
     "(gh secret set ANTHROPIC_API_KEY -R HammerTime19/intel60)."),
    ("cron-job.org GitHub token", "2028-01-02",
     "github.com/settings/personal-access-tokens: regenerate the cyberbrief-timer token, "
     "then paste it into the cron-job's Authorization header after 'Bearer '."),
    ("intel60.app domain", "2027-10-28",
     "Cloudflare > Domain Registration > intel60.app: auto-renew should handle it; check it renewed "
     "and the card on file is still valid."),
]
RENEWAL_ALERT_DAYS = (7, 3, 1, 0)  # remind this many days before each expiry; daily once expired
