"""
Recorded Future — Daily Intelligence & DRP Alerts Brief (v3)
Classic alerts only. Sums reference counts from alert titles.

How RF classic alerts work:
  Each daily rule firing produces ONE alert record with a title like
  "Potential Logo Abuse Detection - 50 references". The number in the title
  is the hit/reference count shown on the portal. We extract it and sum
  per rule so counts match what you see in the RF portal.

Usage:
  python3 rf_daily_brief.py               # today UTC
  python3 rf_daily_brief.py 2026-04-22    # specific date
  python3 rf_daily_brief.py --debug       # show raw records and parsing
"""

import os
import re
import sys
import argparse
import requests
from datetime import datetime, timezone
from collections import defaultdict

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
parser = argparse.ArgumentParser(description="Recorded Future daily classic alerts brief")
parser.add_argument("date", nargs="?", help="YYYY-MM-DD (UTC). Defaults to today UTC.")
parser.add_argument("--debug", action="store_true", help="Print diagnostic info to stderr")
args = parser.parse_args()

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
RF_API_KEY = "853adab484f6483e892cdc67e6d88de7"
if not RF_API_KEY:
    print("ERROR: RF_API_KEY environment variable not set.", file=sys.stderr)
    sys.exit(1)

if args.date:
    target_date = datetime.strptime(args.date, "%Y-%m-%d").date()
else:
    target_date = datetime.now(timezone.utc).date()

date_str = target_date.strftime("%Y-%m-%d")
display_date = target_date.strftime("%-d %B %Y")  # e.g. "23 April 2026"

HEADERS = {"X-RFToken": RF_API_KEY, "Content-Type": "application/json"}
CLASSIC_URL = "https://api.recordedfuture.com/alert/v3"


def dbg(msg):
    if args.debug:
        print(f"[DEBUG] {msg}", file=sys.stderr)


# Matches " - N reference(s)" and "N hit(s)" style counts at the end of a title.
# Examples:
#   "Potential Logo Abuse Detection - 50 references"  -> 50
#   "Company Email on Code Repository - 1 reference"  -> 1
#   "TPR - Cyber Attack Targeting Vendor - 13 hits"   -> 13
COUNT_RE = re.compile(r"\s-\s(\d+)\s+(?:references?|hits?|events?|mentions?)\s*$", re.IGNORECASE)


def extract_reference_count(title):
    """Extract the embedded count from an alert title. Returns 1 if none found."""
    if not title:
        return 1
    m = COUNT_RE.search(title)
    if m:
        return int(m.group(1))
    return 1


# ---------------------------------------------------------------------------
# Fetch classic alerts for the target date
# ---------------------------------------------------------------------------
def fetch_classic_alerts(date_str):
    """
    Returns list of (rule_name, title, reference_count) tuples.
    Paginates using from+limit (API hard cap: from+limit <= 1000).
    """
    records = []
    limit = 1000
    offset = 0
    triggered_range = f"[{date_str},{date_str}]"
    dbg(f"GET {CLASSIC_URL} triggered={triggered_range}")

    while True:
        params = {
            "triggered": triggered_range,
            "limit": limit,
            "fields": "id,rule,title",
        }
        if offset > 0:
            params["from"] = offset

        r = requests.get(CLASSIC_URL, headers=HEADERS, params=params, timeout=60)
        r.raise_for_status()
        body = r.json()

        data = body.get("data", []) or []
        counts = body.get("counts", {}) or {}
        returned = counts.get("returned", len(data))
        total = counts.get("total", 0)
        dbg(f"page: returned={returned} total={total} offset={offset}")

        for alert in data:
            rule_name = (alert.get("rule") or {}).get("name") or "(Unnamed Rule)"
            title = alert.get("title") or ""
            count = extract_reference_count(title)
            records.append((rule_name, title, count))
            dbg(f"  {rule_name!r} title={title!r} -> count={count}")

        offset += returned
        if returned == 0 or offset >= total or offset >= 1000:
            break

    return records


# ---------------------------------------------------------------------------
# Rule-name normalization (matches the labels your portal shows)
# ---------------------------------------------------------------------------
RULE_NAME_OVERRIDES = {
    "Vulnerability Intelligence from Insikt Group": "Vuln Intelligence",
    "Company Email on Code Repository": "Company Email on Code Repo",
    "Brand name in suspicious websites content (OCR)": "Brand Name in Suspicious Websites OCR",
    "Brand on Cyber-Focused Messaging Channels": "Brand on Cyber Focused Messaging Channels",
    "IP Address Mentions": "IP Address Mention",
}


def normalize_rule_name(name):
    # Collapse repeated whitespace first (some rule names have double spaces)
    clean = re.sub(r"\s+", " ", (name or "").strip())
    return RULE_NAME_OVERRIDES.get(clean, clean)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    try:
        records = fetch_classic_alerts(date_str)
    except requests.HTTPError as e:
        print(f"ERROR fetching alerts: {e}  body={e.response.text[:500]}", file=sys.stderr)
        return

    # Sum reference counts per (normalized) rule name
    per_rule = defaultdict(int)
    for rule_name, _title, count in records:
        per_rule[normalize_rule_name(rule_name)] += count

    # Output
    print(f"Intelligence and DRP Alerts for {display_date} by alert type:")
    if not per_rule:
        print("  (no alerts found for this date)")
        return

    total_refs = 0
    for rule_name, count in sorted(per_rule.items(), key=lambda kv: (-kv[1], kv[0].lower())):
        label = "Alert" if count == 1 else "Alerts"
        print(f"{rule_name} - {count} {label}")
        total_refs += count

    print()
    print(f"[Totals] Alert records: {len(records)}  |  Total references across all rules: {total_refs}")


if __name__ == "__main__":
    main()
