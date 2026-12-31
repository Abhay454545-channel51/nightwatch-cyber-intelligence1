#!/usr/bin/env python3
import json
import re
import html
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

OUTPUT = Path("public/data/cyber-news.json")

FEEDS = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "media"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "media"),
    ("SecurityWeek", "https://www.securityweek.com/feed/", "media"),
    ("The Record", "https://therecord.media/feed", "media"),
    ("CISA Alerts", "https://www.cisa.gov/cybersecurity-advisories/alerts.xml", "official"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml", "official"),
    ("Google News India", "https://news.google.com/rss/search?q=India+cybersecurity+OR+CERT-In+OR+UPI+fraud+OR+India+data+breach+when:14d&hl=en-IN&gl=IN&ceid=IN:en", "india"),

]

CYBER_WORDS = re.compile(
    r"\b(cyber|hack|ransomware|breach|malware|phishing|"
    r"data leak|vulnerability|exploit|botnet|ddos|"
    r"security advisory|zero.day|credential theft)\b", re.I
)
INDIA_WORDS = re.compile(
    r"\b(india|indian|CERT-In|CERT In|New Delhi|Mumbai|Bengaluru|"
    r"Hyderabad|Chennai|Kolkata|Pune)\b", re.I
)
CRITICAL_WORDS = re.compile(
    r"\b(critical|actively exploited|zero.day|ransomware|"
    r"remote code execution|actively exploited vulnerability)\b", re.I
)
INVESTIGATION_WORDS = re.compile(
    r"\b(under investigation|investigating|investigation underway|"
    r"probe launched|authorities probe)\b", re.I
)

def clean(value):
    value = re.sub(r"<[^>]+>", " ", value or "")
    value = html.unescape(value)
    return re.sub(r"\s+", " ", value).strip()

def child_text(element, names):
    for child in element:
        tag = child.tag.split("}")[-1].lower()
        if tag in names:
            if tag == "encoded":
                return child.text or ""
            return child.text or ""
    return ""

def parse_date(value):
    if not value:
        return ""
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except Exception:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt.astimezone(timezone.utc).isoformat()
        except Exception:
            return ""

def parse_feed(name, url, kind):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "NightwatchCyberIntelligence/1.0"}
    )
    with urllib.request.urlopen(request, timeout=18) as response:
        root = ET.fromstring(response.read())

    entries = []
    for node in root.iter():
        tag = node.tag.split("}")[-1].lower()
        if tag not in ("item", "entry"):
            continue

        title = clean(child_text(node, {"title"}))
        description = clean(
            child_text(node, {"description", "summary", "content", "encoded"})
        )

        link = child_text(node, {"link"})
        if not link:
            for child in node:
                if child.tag.split("}")[-1].lower() == "link":
                    link = child.attrib.get("href", "")
                    if link:
                        break

        published = (
            child_text(node, {"pubdate", "published", "updated", "date"})
        )
        if not title or not link:
            continue

        publisher = clean(child_text(node, {"source"})) or name
        entries.append({
            "title": title[:240],
            "summary": description[:220],
            "url": link.strip(),
            "source": publisher[:100],
            "publishedAt": parse_date(published),
            "kind": kind,
        })

    return entries

def verification(item):
    text = item["title"] + " " + item["summary"]
    if item["kind"] == "official":
        return "confirmed"
    if INVESTIGATION_WORDS.search(text):
        return "under-investigation"
    return "unverified"

def severity(item):
    text = item["title"] + " " + item["summary"]
    if CRITICAL_WORDS.search(text):
        return "critical"
    if re.search(
        r"\b(known exploited|actively exploited|high severity|"
        r"remote code execution|data breach|compromised|"
        r"security breach|zero.day vulnerability)\b",
        text, re.I
    ):
        return "high"
    return "medium"

def main():
    collected = []
    source_status = []

    for name, url, kind in FEEDS:
        try:
            entries = parse_feed(name, url, kind)
            collected.extend(entries)
            source_status.append({"source": name, "status": "ok", "items": len(entries)})
            print(f"[OK] {name}: {len(entries)} items")
        except Exception as exc:
            source_status.append({"source": name, "status": "unavailable"})
            print(f"[WARN] {name}: {exc}")

    # Keep only recent items when a valid publication date is available.
    now = datetime.now(timezone.utc)
    recent = []
    for item in collected:
        if item["publishedAt"]:
            try:
                dt = datetime.fromisoformat(item["publishedAt"])
                if (now - dt).total_seconds() > 14 * 86400:
                    continue
                if dt > now:
                    continue
            except Exception:
                pass
        recent.append(item)

    # De-duplicate by original article URL.
    unique = {}
    for item in recent:
        unique.setdefault(item["url"], item)
    recent = list(unique.values())

    def prepare(item, country):
        text = item["title"] + " " + item["summary"]
        return {
            "title": item["title"],
            "summary": item["summary"],
            "url": item["url"],
            "source": item["source"],
            "publishedAt": item["publishedAt"],
            "country": country,
            "severity": severity(item),
            "verification": verification(item),
        }

    # Newest articles first.
    recent.sort(key=lambda x: x["publishedAt"] or "", reverse=True)

    global_items = [
        prepare(x, "Global") for x in recent
        if x["kind"] == "media"
        and CYBER_WORDS.search(x["title"] + " " + x["summary"])
    ][:5]

    # Keep all India-related articles; no artificial 10-item limit.
    india_items = [
        prepare(x, "India") for x in recent
        if (
            x["kind"] == "india"
            or (
                INDIA_WORDS.search(x["title"] + " " + x["summary"])
                and CYBER_WORDS.search(x["title"] + " " + x["summary"])
            )
        )
    ]

    # All critical-severity stories from every collected source.
    alert_items = [
        prepare(x, "Critical") for x in recent
        if severity(x) == "critical"
    ]

    payload = {
        "generatedAt": now.isoformat(),
        "sourceStatus": source_status,
        "global": global_items,
        "india": india_items,
        "alerts": alert_items,
    }

    # Do not replace a useful existing snapshot with an empty result.
    total = len(global_items) + len(india_items) + len(alert_items)
    if total == 0 and OUTPUT.exists():
        print("[WARN] No news items collected; retaining previous JSON snapshot.")
        return

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    temp = OUTPUT.with_suffix(".json.tmp")
    temp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temp.replace(OUTPUT)
    print(f"[DONE] Wrote {OUTPUT}: global={len(global_items)}, India={len(india_items)}, alerts={len(alert_items)}")

if __name__ == "__main__":
    main()
