#!/usr/bin/env python3
"""Light live-site accuracy check for SetAside Signal (stdlib only, no browser).
Exits non-zero on any problem so GitHub Actions emails the repo owner."""
import json, os, re, sys, urllib.request, urllib.error
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

BASE = os.environ.get("SITE_BASE", "https://setasidesignal.net").rstrip("/")
UA = {"User-Agent": "SetAsideSignal-LightAccuracy/1.0"}
PAGES = ["/", "/sponsor/", "/sponsor-terms/", "/blog/", "/set-aside/",
         "/set-aside/small-business-set-aside-total/", "/sitemap.xml", "/robots.txt"]
BAD = re.compile(r"(?i)(lorem ipsum|\bTODO\b|\{\{|\bNaN\b|\bundefined\b)")
SCRIPT = re.compile(r"(?is)<(script|style)\b[^>]*>.*?</\1>")
TAG = re.compile(r"(?s)<[^>]+>")
CT = ZoneInfo("America/Chicago")

def fetch(p):
    try:
        with urllib.request.urlopen(urllib.request.Request(BASE + p, headers=UA), timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception as e:
        return 0, str(e)

problems, lines = [], []
for p in PAGES:
    code, body = fetch(p)
    lines.append(f"{code} {p}")
    if code != 200:
        problems.append(f"{p} returned {code}")
        continue
    if p.endswith("/"):
        text = TAG.sub(" ", SCRIPT.sub(" ", body))
        m = BAD.search(text)
        if m:
            i = m.start()
            problems.append(f"{p} placeholder text {m.group(0)!r}: ...{' '.join(text[max(0,i-60):i+60].split())}...")

today = datetime.now(CT).date()
code, body = fetch("/data.json")
try:
    d = json.loads(body)
    gen = datetime.fromisoformat(d["generated"].replace("Z", "+00:00")).astimezone(CT).date()
    lines.append(f"data.json generated {gen} (CT), {d.get('count')} opportunities")
    if gen not in (today, today - timedelta(days=1)):
        problems.append(f"data.json stale: generated {gen}, today is {today} CT")
    if not d.get("count"):
        problems.append("data.json has 0 opportunities")
except Exception as e:
    problems.append(f"/data.json unreadable (HTTP {code}): {e}")

out = "## SetAside Signal light accuracy\n" + "\n".join(f"- {l}" for l in lines) + "\n\n"
out += ("**PROBLEMS:**\n" + "\n".join(f"- {x}" for x in problems)) if problems else "All checks passed."
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write(out + "\n")
print(out)
sys.exit(1 if problems else 0)
