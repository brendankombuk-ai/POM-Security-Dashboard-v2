#!/usr/bin/env python3
"""
POM Security Group — WhatsApp Chat Parser
==========================================
Parses a WhatsApp exported .txt chat file, categorises security incidents
by keyword matching, and outputs structured CSV + JSON files ready to
load into the POM Security Intelligence Dashboard.

USAGE:
    python pom_security_parser.py                          # uses default: WhatsApp Chat.txt
    python pom_security_parser.py "My Group Export.txt"   # custom file name
    python pom_security_parser.py --help                   # show help

OUTPUT FILES:
    incidents.csv        — spreadsheet-ready, one row per incident
    incidents.json       — paste directly into dashboard DATA variable
    parser_report.txt    — summary stats + unmatched message samples
"""

import re
import csv
import json
import sys
import os
from datetime import datetime
from collections import defaultdict

# ─────────────────────────────────────────────────────────────────────────────
# INCIDENT CATEGORIES & KEYWORDS
# Add or edit keywords freely. All matching is case-insensitive.
# ─────────────────────────────────────────────────────────────────────────────

CATEGORIES = {

    "Vehicle Theft": {
        "severity": "High",
        "keywords": [
            "stolen vehicle", "vehicle stolen", "stolen car", "car stolen",
            "stolen truck", "truck stolen", "stolen bus", "bus stolen",
            "stolen van", "van stolen", "stolen ute", "ute stolen",
            "stolen hilux", "hilux stolen", "stolen landcruiser",
            "stolen pajero", "stolen navara", "stolen fortuner",
            "stolen pickup", "pickup stolen", "vehicle missing",
            "car missing", "hijacked vehicle", "carjacked", "carjacking",
            "plate", "registration stolen", "rims stolen", "tyres stolen",
            "motor vehicle theft", "MVT",
        ],
    },

    "Armed Robbery": {
        "severity": "High",
        "keywords": [
            "hold up", "holdup", "held up", "armed robbery", "robbery",
            "robbed", "robbers", "stick up", "stickup",
            "knife point", "knifepoint", "gunpoint", "gun point",
            "bush knife", "bushknife", "machete",
            "at gun", "at knife", "demand money", "snatch",
            "bag snatched", "phone snatched", "purse snatched",
            "wallet taken", "cash taken", "money demanded",
            "thieves", "thief", "bandits", "raskols", "rascals",
            "gang robbery", "store robbed", "shop robbed",
        ],
    },

    "Sexual Violence": {
        "severity": "High",
        "keywords": [
            "rape", "raped", "rapist", "sexual assault", "sexually assaulted",
            "sexual violence", "GBV", "gender based violence",
            "molested", "molestation", "indecent act",
            "sexual abuse", "abuse", "violated",
        ],
    },

    "Assault": {
        "severity": "Medium",
        "keywords": [
            "fight", "fighting", "fights", "brawl", "brawling",
            "attacked", "attack", "assault", "assaulted",
            "beaten", "beat up", "stabbed", "stabbing", "stab",
            "slashed", "slashing", "punched", "kicked",
            "mob attack", "gang fight", "tribal fight", "tribal conflict",
            "bottle", "rock throwing", "stone throwing",
            "man hit", "woman hit", "person hit",
            "blood", "injured", "wounds", "wounded",
        ],
    },

    "Shooting": {
        "severity": "High",
        "keywords": [
            "shot", "shooting", "gunshot", "gunshots", "gun shot",
            "fired", "gunfire", "gun fire", "shots fired",
            "pistol", "firearm", "rifle", "weapon discharged",
            "bullet", "bullets", "killed by gun", "gun wound",
        ],
    },

    "Road Accident": {
        "severity": "Medium",
        "keywords": [
            "accident", "accidents", "crash", "crashes", "crashed",
            "collision", "collided", "hit and run", "road accident",
            "traffic accident", "MVA", "motor vehicle accident",
            "overturned", "rolled", "rollover", "head on",
            "rear end", "swerved", "knocked down", "pedestrian hit",
            "bus accident", "truck accident",
        ],
    },

    "Break & Enter": {
        "severity": "Medium",
        "keywords": [
            "break in", "break-in", "break and enter", "break & enter",
            "broken into", "broke in", "burglary", "burgled",
            "house robbed", "home invaded", "home invasion",
            "door kicked", "window smashed", "gate cut",
            "fence cut", "compound entered", "warehouse broken",
            "office broken", "store broken into", "shop broken",
        ],
    },

    "Kidnapping": {
        "severity": "High",
        "keywords": [
            "kidnap", "kidnapped", "kidnapping", "abducted", "abduction",
            "taken hostage", "hostage", "missing person",
            "person missing", "child missing", "woman missing",
            "man missing", "whereabouts unknown",
        ],
    },

    "Fire": {
        "severity": "Medium",
        "keywords": [
            "fire", "fires", "burning", "burned", "burnt",
            "arson", "house fire", "building fire", "bush fire",
            "grass fire", "explosion", "exploded",
        ],
    },

    "Protest / Riot": {
        "severity": "Medium",
        "keywords": [
            "riot", "rioting", "protest", "protesters", "protesting",
            "blockade", "road block", "roadblock", "blockage",
            "crowd", "mob", "unrest", "demonstration",
            "tyre burning", "looting", "looted",
        ],
    },

    "Suspicious Activity": {
        "severity": "Low",
        "keywords": [
            "suspicious", "suspect", "loitering", "prowling",
            "strange men", "unknown men", "unfamiliar vehicle",
            "vehicle circling", "men watching", "casing",
            "suspicious vehicle", "suspicious person",
            "following", "being followed", "tailing",
        ],
    },

    "Drug Activity": {
        "severity": "Low",
        "keywords": [
            "drugs", "drug deal", "drug dealing", "marijuana", "ganja",
            "cannabis", "homebrew", "steam", "drug bust",
            "drugs found", "drug seizure",
        ],
    },

    "Police / Emergency": {
        "severity": "Low",
        "keywords": [
            "police attending", "cops on scene", "police response",
            "ambulance", "fire truck", "emergency services",
            "siren", "sirens", "police station", "arrested",
            "arrest", "detained", "lockdown", "curfew",
        ],
    },
}

# ─────────────────────────────────────────────────────────────────────────────
# PORT MORESBY SUBURB / LOCATION KEYWORDS
# ─────────────────────────────────────────────────────────────────────────────

SUBURBS = [
    "Boroko", "Gordons", "Waigani", "Gerehu", "Hohola", "Tokarara",
    "Sabama", "Six Mile", "6 Mile", "6mile", "Badili", "Moresby South",
    "Moresby North", "Konedobu", "Granville", "Erima", "Morata",
    "Taurama", "Murray Barracks", "Jacksons", "Airport", "Motukea",
    "Hanuabada", "Koki", "Badili", "Ela Beach", "Town", "CBD",
    "Downtown", "Harbour", "Port Moresby", "POM", "NCD",
    "Saraga", "Nine Mile", "9 Mile", "9mile", "Fourteen Mile",
    "14 Mile", "14mile", "Sogeri", "Vision City", "Hubert Murray",
    "Kumul Highway", "Poreporena", "Touaguba", "Paga Hill",
    "Lahara", "Burns Peak", "Kaugere", "Manu Autoport",
]

# ─────────────────────────────────────────────────────────────────────────────
# WHATSAPP MESSAGE REGEX
# Handles both 12h (2/06/2026, 2:15 pm) and 24h (2/06/2026, 14:15)
# Handles iOS and Android export formats
# ─────────────────────────────────────────────────────────────────────────────

WA_PATTERNS = [
    # Android: DD/MM/YYYY, HH:MM - Sender: Message
    re.compile(
        r'^(\d{1,2}/\d{1,2}/\d{2,4}),?\s+(\d{1,2}:\d{2}(?:\s?[ap]m)?)\s*[-–]\s*([^:]+?):\s*(.+)$',
        re.IGNORECASE
    ),
    # iOS: [DD/MM/YYYY, HH:MM:SS AM] Sender: Message
    re.compile(
        r'^\[(\d{1,2}/\d{1,2}/\d{2,4}),?\s+(\d{1,2}:\d{2}(?::\d{2})?(?:\s?[ap]m)?)\]\s+([^:]+?):\s*(.+)$',
        re.IGNORECASE
    ),
]

SYSTEM_MSG_PATTERNS = [
    "messages and calls are end-to-end encrypted",
    "changed the subject",
    "added you",
    "left",
    "removed",
    "changed their phone number",
    "changed this group",
    "pinned a message",
    "deleted this message",
    "this message was deleted",
    "<media omitted>",
    "missed voice call",
    "missed video call",
    "image omitted",
    "video omitted",
    "audio omitted",
    "document omitted",
    "sticker omitted",
    "gif omitted",
    "contact card omitted",
    "location:",
]


def parse_date(date_str: str) -> datetime | None:
    """Try multiple date formats used by WhatsApp across locales."""
    formats = [
        "%d/%m/%Y", "%d/%m/%y",
        "%m/%d/%Y", "%m/%d/%y",
        "%d/%m/%Y", "%d.%m.%Y",
    ]
    for fmt in formats:
        try:
            return datetime.strptime(date_str.strip(), fmt)
        except ValueError:
            continue
    return None


def parse_time(time_str: str) -> str:
    """Normalise time to 24h HH:MM."""
    ts = time_str.strip().lower().replace("\u202f", " ")
    for fmt in ["%I:%M %p", "%I:%M%p", "%H:%M", "%I:%M:%S %p", "%H:%M:%S"]:
        try:
            return datetime.strptime(ts, fmt).strftime("%H:%M")
        except ValueError:
            continue
    return time_str


def extract_suburb(text: str) -> str:
    """Return the first matching suburb name found in the message text."""
    for suburb in SUBURBS:
        if re.search(r'\b' + re.escape(suburb) + r'\b', text, re.IGNORECASE):
            # Normalise aliases
            if suburb.lower() in ("6 mile", "6mile"):
                return "Six Mile"
            if suburb.lower() in ("9 mile", "9mile"):
                return "Nine Mile"
            if suburb.lower() in ("14 mile", "14mile"):
                return "Fourteen Mile"
            return suburb
    return "Unknown"


def categorise(text: str) -> tuple[str, str]:
    """
    Return (category, severity) for the best matching category,
    or ('Uncategorised', 'Low') if nothing matches.
    Uses word-boundary matching to avoid false positives.
    """
    text_lower = text.lower()
    best_category = "Uncategorised"
    best_severity = "Low"
    best_matches = 0

    priority_order = [
        "Shooting", "Sexual Violence", "Kidnapping",
        "Armed Robbery", "Vehicle Theft", "Break & Enter",
        "Assault", "Road Accident", "Fire",
        "Protest / Riot", "Drug Activity",
        "Suspicious Activity", "Police / Emergency",
    ]

    for cat in priority_order:
        info = CATEGORIES[cat]
        matches = 0
        for kw in info["keywords"]:
            pattern = r'\b' + re.escape(kw.lower()) + r'\b'
            if re.search(pattern, text_lower):
                matches += 1
        if matches > best_matches:
            best_matches = matches
            best_category = cat
            best_severity = info["severity"]

    return best_category, best_severity


def is_system_message(text: str) -> bool:
    """Return True if the message is a WhatsApp system/meta message."""
    text_lower = text.lower().strip()
    return any(pat in text_lower for pat in SYSTEM_MSG_PATTERNS)


def parse_whatsapp_export(filepath: str) -> list[dict]:
    """
    Read a WhatsApp .txt export and return a list of parsed message dicts.
    Handles multi-line messages (continuation lines with no timestamp).
    """
    messages = []
    current = None

    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"\n❌  File not found: {filepath}")
        print("    Make sure the exported .txt file is in the same folder as this script.\n")
        sys.exit(1)

    for line in lines:
        line = line.rstrip("\n").rstrip("\r")

        matched = False
        for pattern in WA_PATTERNS:
            m = pattern.match(line)
            if m:
                if current:
                    messages.append(current)
                date_obj = parse_date(m.group(1))
                current = {
                    "date_raw": m.group(1),
                    "date": date_obj.strftime("%Y-%m-%d") if date_obj else m.group(1),
                    "time": parse_time(m.group(2)),
                    "sender": m.group(3).strip(),
                    "message": m.group(4).strip(),
                    "days_ago": (datetime.today() - date_obj).days if date_obj else 0,
                }
                matched = True
                break

        if not matched and current:
            # Continuation of previous message
            current["message"] += " " + line.strip()

    if current:
        messages.append(current)

    return messages


def extract_incidents(messages: list[dict]) -> tuple[list[dict], list[dict]]:
    """
    From parsed messages, return:
      - incidents   : messages that match a security keyword
      - unmatched   : messages that didn't match (for review)
    """
    incidents = []
    unmatched = []

    for msg in messages:
        text = msg["message"]

        if is_system_message(text):
            continue
        if len(text.strip()) < 8:
            continue

        category, severity = categorise(text)
        suburb = extract_suburb(text)

        if category == "Uncategorised":
            unmatched.append(msg)
            continue

        incidents.append({
            "date": msg["date"],
            "time": msg["time"],
            "suburb": suburb,
            "type": category,
            "severity": severity,
            "details": text[:300],           # truncate very long messages
            "sender": msg["sender"],
            "days_ago": msg.get("days_ago", 0),
            "raw_message": text,
        })

    return incidents, unmatched


def write_csv(incidents: list[dict], output_path: str):
    fields = ["date", "time", "suburb", "type", "severity", "details", "sender"]
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(incidents)
    print(f"  ✔  CSV  → {output_path}  ({len(incidents)} rows)")


def write_json(incidents: list[dict], output_path: str):
    """Output JSON matching the dashboard DATA format exactly."""
    dashboard_data = []
    for inc in incidents:
        dashboard_data.append({
            "date": inc["date"],
            "time": inc["time"],
            "suburb": inc["suburb"],
            "type": inc["type"],
            "details": inc["details"],
            "severity": inc["severity"],
            "daysAgo": inc["days_ago"],
        })
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(dashboard_data, f, indent=2, ensure_ascii=False)
    print(f"  ✔  JSON → {output_path}  ({len(dashboard_data)} records)")


def write_report(
    incidents: list[dict],
    unmatched: list[dict],
    total_messages: int,
    output_path: str,
):
    """Write a human-readable summary report."""
    cat_counts = defaultdict(int)
    suburb_counts = defaultdict(int)
    severity_counts = defaultdict(int)

    for inc in incidents:
        cat_counts[inc["type"]] += 1
        suburb_counts[inc["suburb"]] += 1
        severity_counts[inc["severity"]] += 1

    lines = [
        "=" * 60,
        "  POM SECURITY PARSER — REPORT",
        "=" * 60,
        f"  Generated : {datetime.now().strftime('%d %b %Y  %H:%M')}",
        f"  Total messages parsed  : {total_messages:,}",
        f"  Security incidents found: {len(incidents):,}",
        f"  Unmatched messages      : {len(unmatched):,}",
        "",
        "─" * 60,
        "  INCIDENTS BY CATEGORY",
        "─" * 60,
    ]

    for cat, count in sorted(cat_counts.items(), key=lambda x: -x[1]):
        bar = "█" * min(count, 40)
        lines.append(f"  {cat:<25} {count:>4}  {bar}")

    lines += ["", "─" * 60, "  INCIDENTS BY SUBURB (top 15)", "─" * 60]
    for suburb, count in sorted(suburb_counts.items(), key=lambda x: -x[1])[:15]:
        bar = "█" * min(count, 40)
        lines.append(f"  {suburb:<25} {count:>4}  {bar}")

    lines += ["", "─" * 60, "  SEVERITY BREAKDOWN", "─" * 60]
    for sev in ["High", "Medium", "Low"]:
        count = severity_counts.get(sev, 0)
        pct = round(count / len(incidents) * 100) if incidents else 0
        lines.append(f"  {sev:<10} {count:>4}  ({pct}%)")

    if unmatched:
        lines += [
            "", "─" * 60,
            "  SAMPLE UNMATCHED MESSAGES (first 20)",
            "  These may contain incidents — review and add keywords",
            "─" * 60,
        ]
        for msg in unmatched[:20]:
            preview = msg["message"][:120].replace("\n", " ")
            lines.append(f"  [{msg['date']} {msg['time']}] {msg['sender'][:20]}: {preview}")

    lines += ["", "=" * 60, "  END OF REPORT", "=" * 60]

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"  ✔  Report → {output_path}")


# ─────────────────────────────────────────────────────────────────────────────
# DEMO MODE — generates a realistic fake WhatsApp export for testing
# ─────────────────────────────────────────────────────────────────────────────

DEMO_MESSAGES = """14/06/2026, 02:15 - John Kila: Attention everyone, there was a hold up at the Boroko petrol station on Mahuru Street tonight around 2am. Three men with bush knives robbed the cashier.
14/06/2026, 06:42 - Mary Taufa: Good morning all. Heads up - white Toyota Hilux stolen from Gordons market carpark overnight. Plate CBB-112. Please report if seen.
13/06/2026, 21:03 - Peter Aia: Big fight near Stage 3 Gerehu bus stop tonight. Multiple people injured. Police were called. Stay away from that area.
13/06/2026, 14:31 - Sarah Mondo: My neighbour's house on Kerevat Street Boroko was broken into this afternoon. Laptop and cash taken. Front door was kicked in.
12/06/2026, 23:47 - James Vai: SHOOTING reported near Sabama settlement. Gunshots heard, police responding now. Please avoid that area.
12/06/2026, 17:11 - Grace Huai: Silver Mitsubishi Pajero stolen from Vision City carpark this afternoon. Registration plate CAA-879. If you see it please call police.
12/06/2026, 08:22 - Dennis Tarova: Armed robbery at 6 Mile market this morning. Bus passengers robbed at knife point by a group of raskols. Three victims so far.
11/06/2026, 19:56 - Ruth Mea: Road accident on Hubert Murray Highway near Gordons. Two vehicles collided head on. Ambulance on scene. Expect delays.
11/06/2026, 12:02 - Moses Kei: Red Toyota Landcruiser 200 series vehicle stolen from Boroko area overnight. Please keep watch.
11/06/2026, 03:32 - Anna Ilave: Night watchman at Gerehu warehouse was attacked and tied up. Tools and equipment stolen. Very concerning.
10/06/2026, 22:11 - Tom Opo: Store in Tokarara broken into last night. Cash register emptied and window smashed.
10/06/2026, 16:47 - Lucy Bai: Blue Nissan Navara stolen near Gordons Bus Stop this afternoon. Family is very worried.
09/06/2026, 20:33 - Frank Gizo: Liquor store in Badili robbed by armed men this evening. Staff threatened with machete. Police notified.
09/06/2026, 11:16 - Jane Siriosi: Brawl at Moresby South waterfront this morning. Four people involved, punching and bottles were thrown.
08/06/2026, 01:02 - Paul Wari: Tribal fight in Sabama has escalated. One person shot and taken to hospital. Residents please stay indoors.
08/06/2026, 14:21 - Helen Kua: Grey RAV4 stolen from government compound in Waigani today. Plate numbers not yet confirmed.
07/06/2026, 09:03 - Roy Mamu: Daylight robbery near Boroko market. Woman had her handbag snatched by two men on foot who then ran toward Ela Beach area.
07/06/2026, 23:01 - Cecile Gari: Youth gang fight in Gerehu Stage 6. Machetes reported. Please do not travel through that area tonight.
06/06/2026, 18:32 - Vincent Ture: Residential compound gate cut with bolt cutters in Hohola. Suspicious vehicle seen circling before the incident.
05/06/2026, 21:02 - Margaret Opai: Roadblock set up near Six Mile. Three vehicles robbed by armed group. Police on their way.
04/06/2026, 07:46 - Linus Tao: Company van stolen overnight from depot in Gordons. Security cameras were tampered with first.
03/06/2026, 20:01 - Emma Kini: Man attacked and stabbed outside club in Tokarara and taken to hospital. Please be careful at night.
02/06/2026, 22:31 - Reuben Nali: Drive-by shots fired in Boroko area last night. No casualties reported but residents are scared.
01/06/2026, 16:02 - Theresa Opu: Home invaded in Sabama by armed group. Family was threatened. Very traumatic situation.
31/05/2026, 13:22 - Mark Siai: Office building in Waigani entered overnight. Computers and laptops stolen. Security breach under investigation.
30/05/2026, 19:46 - Betty Toro: Construction truck stolen from Badili site during the day. Plate not recorded by guards.
29/05/2026, 23:57 - Chris Nano: Gunfire heard near Gerehu Stage 6 again tonight. Residents sheltering. Tribal conflict ongoing.
28/05/2026, 08:12 - Angela Soru: Fisherman robbed at gunpoint at the Moresby South wharf early this morning. Very brazen attack in daylight.
27/05/2026, 15:30 - Ben Kola: Suspicious men seen loitering near the school in Hohola this afternoon. Parents please be alert.
26/05/2026, 11:45 - Naomi Sali: Rape reported near Gerehu Stage 3. Woman attacked while walking alone. Police have been informed. Very serious.
25/05/2026, 21:10 - David Mea: Traffic accident at the Gordons roundabout. Bus collided with a truck. Several passengers injured. Road blocked.
"""


def create_demo_file(path: str):
    with open(path, "w", encoding="utf-8") as f:
        f.write(DEMO_MESSAGES)
    print(f"\n  Demo file created: {path}")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    print("\n" + "=" * 60)
    print("  POM SECURITY GROUP — WhatsApp Chat Parser")
    print("=" * 60)

    # Determine input file
    if len(sys.argv) > 1:
        if sys.argv[1] in ("-h", "--help"):
            print(__doc__)
            sys.exit(0)
        input_file = sys.argv[1]
    else:
        # Default filenames WhatsApp uses on Android and iOS
        candidates = [
            "WhatsApp Chat.txt",
            "WhatsApp Chat - POM Security.txt",
            "_chat.txt",
            "chat.txt",
        ]
        input_file = None
        for c in candidates:
            if os.path.exists(c):
                input_file = c
                break

        if not input_file:
            # No real file found — run demo mode
            print("\n  No WhatsApp export file found in the current folder.")
            print("  Running in DEMO MODE with sample data...\n")
            input_file = "demo_whatsapp_export.txt"
            create_demo_file(input_file)

    print(f"\n  Input : {input_file}")
    print("  Parsing messages...")

    messages = parse_whatsapp_export(input_file)
    print(f"  → {len(messages):,} messages read")

    incidents, unmatched = extract_incidents(messages)
    print(f"  → {len(incidents):,} security incidents identified")
    print(f"  → {len(unmatched):,} messages did not match any category\n")

    print("  Writing output files...")
    write_csv(incidents, "incidents.csv")
    write_json(incidents, "incidents.json")
    write_report(incidents, unmatched, len(messages), "parser_report.txt")

    print("\n" + "─" * 60)
    print("  NEXT STEPS:")
    print("  1. Open parser_report.txt to review what was found")
    print("  2. Open incidents.csv to review / edit in Excel or Google Sheets")
    print("  3. Copy the contents of incidents.json")
    print("     and paste it as the value of the DATA variable")
    print("     inside the POM Security Dashboard HTML file")
    print("─" * 60)

    # Quick summary to screen
    cat_counts = defaultdict(int)
    for inc in incidents:
        cat_counts[inc["type"]] += 1

    print("\n  INCIDENT SUMMARY:")
    for cat, count in sorted(cat_counts.items(), key=lambda x: -x[1]):
        print(f"    {cat:<28} {count}")
    print()


if __name__ == "__main__":
    main()
