#!/usr/bin/env python3
"""
POM Security — Facebook Public Group Scraper
=============================================
Scrapes public Facebook security groups for Port Moresby and extracts
incident data. Uses Playwright (headless browser) to render JavaScript
pages without requiring any Facebook API key or account.

IMPORTANT — LEGAL & ETHICAL NOTE:
  This tool only reads PUBLICLY VISIBLE posts from public Facebook groups.
  It does not log in, bypass any authentication, or access private data.
  Use responsibly and in accordance with Facebook's terms of service.
  Data collected should be used solely for community safety purposes.

INSTALL DEPENDENCIES (run once):
    pip install playwright pandas
    playwright install chromium

USAGE:
    python facebook_scraper.py              # scrape all configured groups
    python facebook_scraper.py --test       # scrape 1 group, 10 posts (quick test)
    python facebook_scraper.py --headless   # run without visible browser window

OUTPUT:
    data/facebook_incidents.csv    — all matched incidents
    data/facebook_raw.json         — raw scraped posts before filtering
    data/facebook_incidents.json   — dashboard-ready JSON

TARGET GROUPS (public POM security groups):
    Edit the GROUPS list below to add or remove groups.
"""

import re
import json
import csv
import time
import random
import sys
import os
from datetime import datetime, timedelta
from pathlib import Path
from collections import defaultdict

# ─────────────────────────────────────────────────────────────────────────────
# TARGET PUBLIC FACEBOOK GROUPS
# Only public groups — no login required to view these
# ─────────────────────────────────────────────────────────────────────────────

GROUPS = [
    {
        "name": "Port Moresby Crime Watch",
        "url": "https://www.facebook.com/groups/portmoresbycrime",
    },
    {
        "name": "PNG Crime Alert",
        "url": "https://www.facebook.com/groups/pngcrimealert",
    },
    {
        "name": "POM Security Updates",
        "url": "https://www.facebook.com/groups/pomsecurity",
    },
    {
        "name": "NCD Safety Network",
        "url": "https://www.facebook.com/groups/ncdsafety",
    },
    {
        "name": "Port Moresby Community Watch",
        "url": "https://www.facebook.com/groups/pomcommunitywatch",
    },
    {
        "name": "Papua New Guinea Safety & Security",
        "url": "https://www.facebook.com/groups/pngsafetyandsecurity",
    },
    {
        "name": "POM Stolen Vehicles",
        "url": "https://www.facebook.com/groups/pomstolenvehicles",
    },
    {
        "name": "NCD Crime & Safety Alerts",
        "url": "https://www.facebook.com/groups/ncdcrimealerts",
    },
]

# ─────────────────────────────────────────────────────────────────────────────
# RE-USE SAME CATEGORIES & KEYWORDS FROM WHATSAPP PARSER
# ─────────────────────────────────────────────────────────────────────────────

CATEGORIES = {
    "Vehicle Theft": {
        "severity": "High",
        "keywords": [
            "stolen vehicle", "vehicle stolen", "stolen car", "car stolen",
            "stolen truck", "truck stolen", "stolen bus", "stolen van",
            "stolen hilux", "stolen landcruiser", "stolen pajero",
            "stolen navara", "carjacked", "carjacking", "hijacked vehicle",
            "motor vehicle theft", "MVT", "plate", "vehicle missing",
        ],
    },
    "Armed Robbery": {
        "severity": "High",
        "keywords": [
            "hold up", "holdup", "held up", "armed robbery", "robbery",
            "robbed", "robbers", "stick up", "bush knife", "machete",
            "at gunpoint", "at knifepoint", "gun point", "knife point",
            "bag snatched", "phone snatched", "raskols", "rascals",
            "store robbed", "shop robbed", "thieves", "thief", "bandits",
        ],
    },
    "Sexual Violence": {
        "severity": "High",
        "keywords": [
            "rape", "raped", "rapist", "sexual assault", "sexually assaulted",
            "sexual violence", "GBV", "gender based violence",
            "molested", "indecent act", "violated",
        ],
    },
    "Assault": {
        "severity": "Medium",
        "keywords": [
            "fight", "fighting", "brawl", "attacked", "assault", "assaulted",
            "beaten", "beat up", "stabbed", "stabbing", "slashed",
            "mob attack", "gang fight", "tribal fight", "tribal conflict",
            "punched", "kicked", "wounded", "injured",
        ],
    },
    "Shooting": {
        "severity": "High",
        "keywords": [
            "shot", "shooting", "gunshot", "gunshots", "shots fired",
            "gunfire", "pistol", "firearm", "rifle", "bullet", "bullets",
        ],
    },
    "Road Accident": {
        "severity": "Medium",
        "keywords": [
            "accident", "crash", "collision", "hit and run", "road accident",
            "traffic accident", "MVA", "overturned", "rolled", "rollover",
            "head on", "knocked down", "pedestrian hit", "bus accident",
        ],
    },
    "Break & Enter": {
        "severity": "Medium",
        "keywords": [
            "break in", "break-in", "broken into", "burglary", "burgled",
            "home invasion", "house robbed", "door kicked", "window smashed",
            "gate cut", "fence cut", "compound entered",
        ],
    },
    "Kidnapping": {
        "severity": "High",
        "keywords": [
            "kidnap", "kidnapped", "abducted", "abduction",
            "taken hostage", "hostage", "missing person",
            "child missing", "woman missing", "man missing",
        ],
    },
    "Fire": {
        "severity": "Medium",
        "keywords": [
            "fire", "fires", "burning", "burned", "burnt",
            "arson", "house fire", "building fire", "explosion",
        ],
    },
    "Protest / Riot": {
        "severity": "Medium",
        "keywords": [
            "riot", "rioting", "protest", "protesters", "blockade",
            "roadblock", "mob", "unrest", "looting", "looted",
        ],
    },
    "Suspicious Activity": {
        "severity": "Low",
        "keywords": [
            "suspicious", "loitering", "prowling", "strange men",
            "vehicle circling", "men watching", "suspicious vehicle",
            "following", "being followed",
        ],
    },
}

SUBURBS = [
    "Boroko", "Gordons", "Waigani", "Gerehu", "Hohola", "Tokarara",
    "Sabama", "Six Mile", "6 Mile", "Badili", "Moresby South",
    "Moresby North", "Konedobu", "Granville", "Erima", "Morata",
    "Taurama", "Murray Barracks", "Hanuabada", "Koki", "Ela Beach",
    "Town", "CBD", "Port Moresby", "POM", "NCD", "Saraga",
    "Nine Mile", "9 Mile", "Fourteen Mile", "14 Mile",
    "Vision City", "Hubert Murray", "Poreporena", "Kaugere",
    "Burns Peak", "Manu Autoport", "Tokarara", "Erima",
]


def categorise(text: str) -> tuple[str, str]:
    text_lower = text.lower()
    best_cat, best_sev, best_n = "Uncategorised", "Low", 0
    priority = ["Shooting", "Sexual Violence", "Kidnapping", "Armed Robbery",
                "Vehicle Theft", "Break & Enter", "Assault", "Road Accident",
                "Fire", "Protest / Riot", "Suspicious Activity"]
    for cat in priority:
        if cat not in CATEGORIES:
            continue
        n = sum(1 for kw in CATEGORIES[cat]["keywords"]
                if re.search(r'\b' + re.escape(kw.lower()) + r'\b', text_lower))
        if n > best_n:
            best_n, best_cat, best_sev = n, cat, CATEGORIES[cat]["severity"]
    return best_cat, best_sev


def extract_suburb(text: str) -> str:
    for suburb in SUBURBS:
        if re.search(r'\b' + re.escape(suburb) + r'\b', text, re.IGNORECASE):
            return suburb
    return "Unknown"


# ─────────────────────────────────────────────────────────────────────────────
# SCRAPER — Playwright headless browser
# ─────────────────────────────────────────────────────────────────────────────

def scrape_group(page, group: dict, max_posts: int = 50) -> list[dict]:
    """Scrape a single public Facebook group page."""
    posts = []
    print(f"\n  Scraping: {group['name']}")
    print(f"  URL: {group['url']}")

    try:
        page.goto(group["url"], timeout=30000, wait_until="domcontentloaded")
        time.sleep(random.uniform(2.5, 4.5))  # polite delay

        # Accept cookies if dialog appears
        try:
            cookie_btn = page.locator('[data-cookiebanner="accept_button"]')
            if cookie_btn.is_visible(timeout=3000):
                cookie_btn.click()
                time.sleep(1)
        except Exception:
            pass

        # Scroll to load posts
        scroll_count = min(max_posts // 5, 15)
        for _ in range(scroll_count):
            page.keyboard.press("End")
            time.sleep(random.uniform(1.8, 3.2))

        # Extract post text — Facebook renders posts in data-ad-preview spans
        # and role="article" containers
        post_elements = page.locator('[role="article"]').all()
        print(f"  Found {len(post_elements)} post containers")

        for el in post_elements[:max_posts]:
            try:
                text = el.inner_text(timeout=2000).strip()
                if len(text) < 30:
                    continue

                # Try to find a timestamp
                timestamp_el = el.locator("abbr[data-utime], a[role='link'] abbr").first
                try:
                    unix_ts = timestamp_el.get_attribute("data-utime", timeout=1000)
                    if unix_ts:
                        dt = datetime.fromtimestamp(int(unix_ts))
                    else:
                        dt = datetime.now()
                except Exception:
                    dt = datetime.now()

                posts.append({
                    "source": group["name"],
                    "date": dt.strftime("%Y-%m-%d"),
                    "time": dt.strftime("%H:%M"),
                    "days_ago": (datetime.now() - dt).days,
                    "text": text[:500],
                })
            except Exception:
                continue

    except Exception as e:
        print(f"  ⚠  Could not scrape {group['name']}: {e}")

    print(f"  → {len(posts)} posts collected")
    return posts


def run_scraper(groups: list[dict], headless: bool = True, max_posts: int = 50):
    """Main scraping function using Playwright."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("\n❌  Playwright not installed.")
        print("    Run:  pip install playwright && playwright install chromium\n")
        sys.exit(1)

    all_posts = []
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=headless,
            args=[
                "--no-sandbox",
                "--disable-blink-features=AutomationControlled",
            ],
        )
        context = browser.new_context(
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36"
            ),
            viewport={"width": 1280, "height": 900},
        )
        page = context.new_page()

        for group in groups:
            posts = scrape_group(page, group, max_posts)
            all_posts.extend(posts)
            # Polite pause between groups
            time.sleep(random.uniform(4, 8))

        browser.close()

    return all_posts


# ─────────────────────────────────────────────────────────────────────────────
# PROCESS RAW POSTS → INCIDENTS
# ─────────────────────────────────────────────────────────────────────────────

def process_posts(posts: list[dict]) -> tuple[list[dict], list[dict]]:
    incidents, unmatched = [], []
    seen = set()  # simple dedup by first 80 chars

    for post in posts:
        text = post["text"]
        key = text[:80].lower().strip()
        if key in seen:
            continue
        seen.add(key)

        category, severity = categorise(text)
        if category == "Uncategorised":
            unmatched.append(post)
            continue

        suburb = extract_suburb(text)
        incidents.append({
            "date": post["date"],
            "time": post["time"],
            "suburb": suburb,
            "type": category,
            "severity": severity,
            "details": text[:300],
            "source": post["source"],
            "days_ago": post.get("days_ago", 0),
        })

    return incidents, unmatched


# ─────────────────────────────────────────────────────────────────────────────
# SAVE OUTPUTS
# ─────────────────────────────────────────────────────────────────────────────

def save_outputs(incidents: list[dict], raw_posts: list[dict], out_dir: str = "data"):
    Path(out_dir).mkdir(exist_ok=True)

    # Raw JSON
    raw_path = os.path.join(out_dir, "facebook_raw.json")
    with open(raw_path, "w", encoding="utf-8") as f:
        json.dump(raw_posts, f, indent=2, ensure_ascii=False)

    # Incidents CSV
    csv_path = os.path.join(out_dir, "facebook_incidents.csv")
    fields = ["date", "time", "suburb", "type", "severity", "details", "source"]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(incidents)

    # Dashboard JSON
    json_path = os.path.join(out_dir, "facebook_incidents.json")
    dashboard_data = [
        {
            "date": i["date"],
            "time": i["time"],
            "suburb": i["suburb"],
            "type": i["type"],
            "details": i["details"],
            "severity": i["severity"],
            "daysAgo": i["days_ago"],
            "source": i.get("source", "Facebook"),
        }
        for i in incidents
    ]
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(dashboard_data, f, indent=2, ensure_ascii=False)

    print(f"\n  ✔  Raw posts  → {raw_path}")
    print(f"  ✔  CSV        → {csv_path}")
    print(f"  ✔  Dashboard  → {json_path}")

    return json_path


# ─────────────────────────────────────────────────────────────────────────────
# MERGE WITH WHATSAPP DATA
# ─────────────────────────────────────────────────────────────────────────────

def merge_all_sources(data_dir: str = "data"):
    """Combine WhatsApp + Facebook JSON files into one merged file."""
    merged = []
    sources = [
        ("incidents.json", "WhatsApp"),
        ("facebook_incidents.json", "Facebook"),
    ]
    for filename, source_label in sources:
        path = os.path.join(data_dir, filename)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                records = json.load(f)
            for r in records:
                r.setdefault("source", source_label)
            merged.extend(records)
            print(f"  + {len(records)} records from {source_label}")

    # Sort by date descending
    merged.sort(key=lambda x: x.get("date", ""), reverse=True)

    # Deduplicate by first 80 chars of details
    seen = set()
    unique = []
    for r in merged:
        key = r.get("details", "")[:80].lower().strip()
        if key not in seen:
            seen.add(key)
            unique.append(r)

    out_path = os.path.join(data_dir, "all_incidents.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(unique, f, indent=2, ensure_ascii=False)

    print(f"\n  ✔  Merged → {out_path}  ({len(unique)} unique incidents)")
    return out_path


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    test_mode = "--test" in sys.argv
    headless = "--headless" in sys.argv or "--test" in sys.argv

    print("\n" + "=" * 60)
    print("  POM Security — Facebook Group Scraper")
    print("=" * 60)

    groups_to_scrape = GROUPS[:1] if test_mode else GROUPS
    max_posts = 10 if test_mode else 50

    print(f"\n  Mode     : {'TEST (1 group)' if test_mode else 'FULL'}")
    print(f"  Groups   : {len(groups_to_scrape)}")
    print(f"  Max posts: {max_posts} per group")
    print(f"  Browser  : {'headless' if headless else 'visible'}")

    raw_posts = run_scraper(groups_to_scrape, headless=headless, max_posts=max_posts)
    print(f"\n  Total posts scraped: {len(raw_posts)}")

    incidents, unmatched = process_posts(raw_posts)
    print(f"  Security incidents : {len(incidents)}")
    print(f"  Unmatched posts    : {len(unmatched)}")

    # Create data dir relative to script location
    script_dir = os.path.dirname(os.path.abspath(__file__))
    data_dir = os.path.join(os.path.dirname(script_dir), "data")

    save_outputs(incidents, raw_posts, data_dir)
    merge_all_sources(data_dir)

    print("\n" + "─" * 60)
    print("  NEXT STEPS:")
    print("  1. Open data/all_incidents.json")
    print("  2. Copy its contents into the dashboard index.html")
    print("     as the value of the const DATA = [...] variable")
    print("─" * 60)

    # Category summary
    cats = defaultdict(int)
    for i in incidents:
        cats[i["type"]] += 1
    print("\n  INCIDENT SUMMARY:")
    for cat, count in sorted(cats.items(), key=lambda x: -x[1]):
        print(f"    {cat:<28} {count}")
    print()


if __name__ == "__main__":
    main()
