# PhishTrace v7 - local web app (runs on your own machine,
# opened in the browser at http://localhost:8090).
#
# Pages: Home dashboard - Run a scan - Check a link - Email & SMS
# Analysis - Threat feeds (CT logs + OpenPhish) - Watchlist -
# Results - Report & takedown pack.
# API: GET /api/check?domain=example.com  (JSON verdict)
#
# Uses only Python's built-in web server - nothing extra to install.
# The scan engine is phishtrace.py, imported from this same folder.
# Passive only: public DNS + WHOIS + URL-text ML scoring.
# It NEVER visits a suspect website. ML output is a probability,
# not proof - a human reviews before any complaint is filed.
#
# Start (inside the project venv, same folder as phishtrace.py):
#   python3 webapp.py
# Then open Firefox at http://localhost:8090  - stop with Ctrl+C.

import csv
import html
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote

import phishtrace as pt

import warnings
warnings.filterwarnings("ignore", message="X does not have valid feature names.*")

PORT = 8090
BASE = os.path.dirname(os.path.abspath(__file__))
MODEL = {"model": None, "features": None, "error": None}
RUNS = {}

RISK_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "SAFE - brand-owned": 3, "WATCH": 4}
RISK_COLOR = {"HIGH": "#dc2626", "MEDIUM": "#ea580c", "LOW": "#9ca3af",
              "SAFE - brand-owned": "#16a34a", "WATCH": "#2563eb"}
RISK_CLASS = {"HIGH": "chip-high", "MEDIUM": "chip-medium", "LOW": "chip-low",
              "SAFE - brand-owned": "chip-safe", "WATCH": "chip-watch"}
RISK_KEYS = ["HIGH", "MEDIUM", "LOW", "SAFE - brand-owned", "WATCH"]

# Lure words: tempting/pressure words attackers put in names and
# messages. SENSITIVE_WORDS comes from the engine (model features);
# EXTRA_LURE_WORDS widens the human-facing flag only.
EXTRA_LURE_WORDS = ["verify", "urgent", "free", "reward", "prize", "winner",
                    "kyc", "blocked", "suspended", "update", "alert",
                    "claim", "offer", "limited", "otp", "password",
                    "refund", "cashback", "gift", "bonus"]
URGENCY_WORDS = ["urgent", "immediately", "blocked", "suspended", "verify now",
                 "kyc", "otp", "prize", "winner", "free", "claim now",
                 "account will be closed", "limited time", "act now",
                 "password expires", "unusual activity", "confirm now",
                 "refund", "cashback", "lottery", "gift card"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly",
              "shorturl.at", "is.gd", "ow.ly"}
RISKY_TLDS = {".xyz", ".top", ".click", ".link", ".online", ".site",
              ".club", ".buzz", ".work", ".live", ".icu", ".rest"}

CSS = """
* { box-sizing: border-box; }
body { font-family: "JetBrains Mono", "DejaVu Sans Mono", "Cascadia Code",
       Consolas, monospace; margin: 0; color: #14201a; font-size: 14.5px;
       line-height: 1.55;
       background: linear-gradient(180deg, #eef7f1 0, #f7faf8 260px, #f7faf8 100%); }
.topbar { background: rgba(255,255,255,.92); border-bottom: 1px solid #dfe9e2;
          position: sticky; top: 0; z-index: 5; backdrop-filter: blur(6px); }
header { padding: 18px 28px 4px; max-width: min(1480px, 94vw); margin: 0 auto; }
header h1 { margin: 0; font-size: 25px; font-weight: 800; display: inline;
            letter-spacing: -0.5px; }
header h1 .accent { color: #059669; }
header > span { color: #5f7268; font-size: 12.5px; margin-left: 14px; }
nav { padding: 8px 28px 14px; max-width: min(1480px, 94vw); margin: 0 auto;
      display: flex; gap: 8px; flex-wrap: wrap; }
nav a { color: #40534a; text-decoration: none; font-size: 13.5px;
        padding: 6px 13px; border-radius: 999px; border: 1px solid transparent; }
nav a:hover { color: #047857; border-color: #a7e8c9; background: #ecfdf5; }
main { padding: 28px; max-width: min(1480px, 94vw); margin: 0 auto 40px; }
h2 { font-size: 20px; font-weight: 800; margin: 30px 0 12px; }
h2:first-child { margin-top: 0; }
h2::before { content: "> "; color: #059669; }
h3 { font-size: 15px; margin: 20px 0 8px; }
a { color: #047857; }
p { margin: 10px 0; }
.hero { background: linear-gradient(135deg, #064e3b, #059669); color: #ecfdf5;
        border-radius: 18px; padding: 26px 28px; margin-bottom: 18px;
        box-shadow: 0 12px 30px rgba(5,150,105,.25); }
.hero h2 { color: #ffffff; margin: 0 0 8px; font-size: 24px; }
.hero h2::before { content: ""; }
.hero p { color: #d1fae5; max-width: 820px; }
.hero .flow { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 14px; }
.hero .flow span { background: rgba(255,255,255,.14); border: 1px solid rgba(255,255,255,.35);
                   padding: 5px 12px; border-radius: 999px; font-size: 12.5px; }
.cards { display: flex; gap: 12px; flex-wrap: wrap; margin: 16px 0; }
.card { background: #ffffff; border: 1px solid #e2ebe5; border-top: 4px solid #d1d5db;
        padding: 15px 18px; min-width: 140px; flex: 1; border-radius: 14px;
        cursor: pointer; box-shadow: 0 2px 8px rgba(20,60,40,.05);
        transition: box-shadow .15s, transform .15s; }
.card:hover { box-shadow: 0 8px 22px rgba(20,60,40,.12); transform: translateY(-2px); }
.card.active { outline: 2px solid #059669; outline-offset: 1px; }
.card b { font-size: 30px; display: block; line-height: 1.1; }
.card small { color: #64766c; font-size: 11px; text-transform: uppercase;
              letter-spacing: 1px; }
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
         gap: 14px; margin: 14px 0; }
.panel { background: #ffffff; border: 1px solid #e2ebe5; border-radius: 16px;
         padding: 18px 20px; box-shadow: 0 2px 8px rgba(20,60,40,.05); }
.panel h3 { margin-top: 0; }
.barrow { display: grid; grid-template-columns: 150px 1fr 44px; gap: 10px;
          align-items: center; margin: 7px 0; font-size: 12.5px; }
.bartrack { background: #e8f0eb; border-radius: 999px; height: 14px; overflow: hidden; }
.barfill2 { height: 100%; border-radius: 999px; min-width: 2px; }
.stages { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
          gap: 12px; margin: 16px 0; }
.stage { background: #ffffff; border: 1px solid #e2ebe5; border-radius: 14px;
         padding: 16px 18px; box-shadow: 0 2px 8px rgba(20,60,40,.05);
         color: #374151; font-size: 13.5px; }
.stage b { color: #14201a; font-size: 14.5px; display: block; margin-bottom: 6px; }
.stage b .num { color: #059669; }
.scanrow { background: #ffffff; border: 1px solid #e2ebe5; border-radius: 14px;
           padding: 14px 18px; margin: 8px 0; display: flex; gap: 16px;
           align-items: center; flex-wrap: wrap;
           box-shadow: 0 2px 8px rgba(20,60,40,.05); }
.scanrow .name { font-weight: 800; }
.scanrow a { font-size: 13px; }
.tablewrap { background: #ffffff; border: 1px solid #e2ebe5; border-radius: 16px;
             overflow-x: auto; box-shadow: 0 2px 8px rgba(20,60,40,.05); }
table { border-collapse: collapse; width: 100%; min-width: 900px; }
th, td { padding: 9px 12px; font-size: 13px; text-align: left; vertical-align: top; }
th { color: #64766c; font-size: 11px; text-transform: uppercase; letter-spacing: 1px;
     border-bottom: 1px solid #e2ebe5; font-weight: 700; background: #f4f9f6; }
td { border-bottom: 1px solid #eef3f0; }
tr:last-child td { border-bottom: none; }
tbody tr:hover td { background: #f6fbf8; }
.chip { padding: 2px 10px; border-radius: 999px; font-size: 11.5px;
        white-space: nowrap; font-weight: 700; }
.chip-high   { background: #fee2e2; color: #991b1b; }
.chip-medium { background: #ffedd5; color: #9a3412; }
.chip-low    { background: #f3f4f6; color: #4b5563; }
.chip-safe   { background: #dcfce7; color: #166534; }
.chip-watch  { background: #dbeafe; color: #1e40af; }
.chip-lure   { background: #fef3c7; color: #92400e; }
.newbadge { background: #059669; color: #fff; padding: 1px 7px; border-radius: 999px;
            font-size: 10.5px; font-weight: 700; margin-left: 8px; }
.mlbar { background: #e8f0eb; border-radius: 999px; height: 7px; width: 74px;
         overflow: hidden; margin-top: 4px; }
.mlbar div { height: 100%; background: #059669; }
input[type=text], textarea { padding: 11px 14px; font-size: 14.5px; width: 360px;
        max-width: 100%; border-radius: 11px; border: 1px solid #cfddd4;
        background: #ffffff; font-family: inherit; color: #14201a; }
textarea { width: 100%; min-height: 150px; resize: vertical; }
input[type=text]:focus, textarea:focus { outline: 2px solid #a7e8c9; border-color: #059669; }
button, .btn { padding: 10px 20px; font-size: 14px; font-family: inherit; font-weight: 700;
         color: #ffffff; border: none; cursor: pointer; border-radius: 11px;
         background: #059669; box-shadow: 0 2px 8px rgba(5,150,105,.35);
         transition: background .15s; display: inline-block; text-decoration: none; }
button:hover, .btn:hover { background: #047857; color: #ffffff; }
button.ghost, .btn.ghost { background: #ffffff; color: #14201a;
               border: 1px solid #cfddd4; box-shadow: none; }
button.ghost:hover, .btn.ghost:hover { border-color: #059669; color: #047857; background: #ecfdf5; }
.term { background: #0c1512; border-radius: 14px; overflow: hidden;
        box-shadow: 0 8px 24px rgba(0,0,0,.20); margin: 14px 0; }
.term-bar { background: #16241d; padding: 9px 14px; color: #9fb8ab; font-size: 12px;
            display: flex; align-items: center; gap: 7px; }
.dot { width: 11px; height: 11px; border-radius: 50%; display: inline-block; }
.term pre { margin: 0; padding: 16px 18px; color: #d7e8dc; overflow-x: auto;
            font-size: 12.5px; line-height: 1.6; font-family: inherit;
            white-space: pre-wrap; word-break: break-word; }
.note { color: #64766c; font-size: 13px; }
.bar { background: #e8f0eb; border-radius: 999px; height: 9px; overflow: hidden;
       margin: 12px 0; }
.bar-fill { height: 100%; width: 0%; border-radius: 999px; background: #059669;
            transition: width .5s; }
.scorecard { background: #ffffff; border: 1px solid #e2ebe5; border-radius: 16px;
             padding: 22px 24px; margin: 16px 0; max-width: 760px;
             box-shadow: 0 2px 8px rgba(20,60,40,.06); }
.scorecard .big { font-size: 46px; font-weight: 800; line-height: 1; }
.scorecard ul { margin: 12px 0 0; padding-left: 20px; color: #374151; }
.toolbar { display: flex; gap: 10px; flex-wrap: wrap; align-items: center;
           margin: 14px 0; }
.toolbar input[type=text] { width: 260px; padding: 9px 12px; font-size: 13.5px; }
.verdict { border-radius: 16px; padding: 20px 22px; margin: 16px 0; color: #ffffff; }
.verdict.safe { background: linear-gradient(135deg, #166534, #16a34a); }
.verdict.suspicious { background: linear-gradient(135deg, #9a3412, #ea580c); }
.verdict.phishing { background: linear-gradient(135deg, #7f1d1d, #dc2626); }
.verdict .big { font-size: 30px; font-weight: 800; }
.msgpreview { background: #ffffff; border: 1px solid #e2ebe5; border-radius: 14px;
              padding: 16px 18px; white-space: pre-wrap; word-break: break-word; }
footer { max-width: min(1480px, 94vw); margin: 0 auto; padding: 0 28px 28px;
         color: #64766c; font-size: 12.5px; }
@media (max-width: 640px) { main { padding: 18px; } header, nav { padding-left: 18px; padding-right: 18px; }
  .barrow { grid-template-columns: 105px 1fr 38px; } }

/* --- Light polish, non-Home pages only (main.polished) --- */
main.polished { padding-top: 24px; }
main.polished h2 { font-size: 21px; letter-spacing: -0.2px; margin: 28px 0 10px; }
main.polished h2:first-child { margin-top: 0; }
main.polished h3 { font-size: 14px; text-transform: uppercase; letter-spacing: .05em;
                   color: #40534a; margin: 22px 0 10px; }
main.polished p { max-width: 92ch; }
main.polished .panel, main.polished .scorecard, main.polished .msgpreview {
  border-color: #d5e0d8; border-radius: 12px;
  box-shadow: 0 1px 2px rgba(23,32,27,.05), 0 4px 14px rgba(23,32,27,.04); }
main.polished .form-panel { max-width: 860px; }
main.polished .form-panel h2 { margin-top: 0; }
main.polished .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); }
main.polished .card { border-color: #d5e0d8; border-radius: 12px; padding: 14px 16px;
  box-shadow: 0 1px 2px rgba(23,32,27,.05), 0 4px 14px rgba(23,32,27,.04); }
main.polished .card:hover { transform: none; box-shadow: 0 4px 14px rgba(23,32,27,.09); }
main.polished .card .card-ctx { display: block; margin-top: 5px; font-size: 12px; color: #64766c; }
main.polished .barrow { grid-template-columns: 150px 1fr 74px; }
main.polished .barrow b { text-align: right; font-variant-numeric: tabular-nums; }
main.polished .toolbar { position: sticky; top: 104px; z-index: 4; background: #ffffff;
  border: 1px solid #d5e0d8; border-radius: 12px; padding: 12px 14px;
  box-shadow: 0 1px 2px rgba(23,32,27,.05), 0 4px 14px rgba(23,32,27,.04); }
main.polished .tablewrap { border-color: #d5e0d8; border-radius: 12px; max-height: 72vh;
  overflow: auto; box-shadow: 0 1px 2px rgba(23,32,27,.05), 0 4px 14px rgba(23,32,27,.04); }
main.polished table { min-width: 820px; font-variant-numeric: tabular-nums; }
main.polished table.compact { min-width: 640px; }
main.polished thead th { position: sticky; top: 0; z-index: 2; background: #f0f5f2;
  padding: 11px 14px; border-bottom: 1px solid #d5e0d8; }
main.polished tbody td { padding: 11px 14px; border-bottom: 1px solid #e8efea; }
main.polished tbody tr:nth-child(even) td { background: #fafcfa; }
main.polished tbody tr:hover td { background: #e7f4ee; }
main.polished td.num, main.polished th.num { text-align: right; font-variant-numeric: tabular-nums; }
main.polished td.num .mlbar { margin-left: auto; }
main.polished .chip { border: 1px solid rgba(20,32,26,.10); padding: 3px 10px; letter-spacing: .02em; }
main.polished input[type=text], main.polished textarea {
  border-color: #c9d8ce; border-radius: 9px; min-height: 44px; }
main.polished input[type=text]:focus, main.polished textarea:focus {
  outline: 2px solid #cde9da; border-color: #059669; }
main.polished button, main.polished .btn { border-radius: 9px; min-height: 42px;
  display: inline-flex; align-items: center; box-shadow: none; }
main.polished button.ghost, main.polished .btn.ghost { border-color: #d5e0d8; }
main.polished a:focus-visible, main.polished button:focus-visible,
main.polished .btn:focus-visible, main.polished input:focus-visible,
main.polished textarea:focus-visible, main.polished .card:focus-visible {
  outline: 2px solid #059669; outline-offset: 2px; }
main.polished .sample-row { display: grid; grid-template-columns: repeat(2, 1fr);
  gap: 10px; margin: 14px 0; max-width: 760px; }
main.polished .sample-row .btn { width: 100%; justify-content: center;
  text-align: center; padding: 10px 14px; }
main.polished .filterbar { background: #ffffff; border: 1px solid #d5e0d8;
  border-radius: 12px; padding: 14px 16px; margin: 14px 0;
  box-shadow: 0 1px 2px rgba(23,32,27,.05), 0 4px 14px rgba(23,32,27,.04); }
main.polished .filterbar .filter-label { font-weight: 800; font-size: 13px;
  text-transform: uppercase; letter-spacing: .05em; color: #40534a; }
main.polished .filter-chips { display: flex; gap: 8px; flex-wrap: wrap;
  align-items: center; margin: 10px 0; }
main.polished .filter-chip { background: #ffffff; color: #14201a;
  border: 1px solid #cfddd4; box-shadow: none; min-height: 38px;
  padding: 7px 14px; border-radius: 999px; font-size: 13px; }
main.polished .filter-chip:hover { border-color: #059669; color: #047857;
  background: #ecfdf5; }
main.polished .filter-chip.active { background: #059669; border-color: #059669;
  color: #ffffff; }
main.polished .filter-chip .fcount { opacity: .75; font-weight: 700; }
main.polished .filter-controls { display: flex; gap: 16px; flex-wrap: wrap;
  align-items: center; }
main.polished .filter-controls label { display: inline-flex; gap: 7px;
  align-items: center; font-size: 13.5px; cursor: pointer; min-height: 38px; }
main.polished .filter-controls input[type=checkbox] { width: 17px; height: 17px;
  accent-color: #059669; cursor: pointer; }
main.polished .filter-controls input[type=text] { width: 240px; min-height: 40px;
  padding: 8px 12px; font-size: 13.5px; }
main.polished .filter-count { color: #64766c; font-size: 12.5px; margin-left: auto; }
main.polished .form-actions { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-top: 14px; }
main.polished .verdict { border-radius: 12px; box-shadow: 0 1px 2px rgba(23,32,27,.08); }
main.polished .verdict.safe { background: #166534; }
main.polished .verdict.suspicious { background: #9a3412; }
main.polished .verdict.phishing { background: #991b1b; }
main.polished .scorecard ul, main.polished .panel ul { margin: 8px 0; padding-left: 20px; }
main.polished .scorecard li, main.polished .panel li { margin: 6px 0; }
main.polished .term { border-radius: 12px; box-shadow: 0 4px 14px rgba(23,32,27,.14); }
main.polished .empty-state { max-width: 720px; }
@media (max-width: 860px) {
  main.polished .toolbar { position: static; }
  main.polished .barrow { grid-template-columns: 105px 1fr 62px; }
  main.polished table { min-width: 680px; }
  main.polished input[type=text] { width: 100% !important; }
}
@media (max-width: 640px) {
  main.polished { padding: 18px 14px 32px; }
  main.polished .cards { grid-template-columns: repeat(2, 1fr); }
  main.polished .form-panel { padding: 16px; }
  main.polished .toolbar .btn, main.polished .toolbar button { flex: 1 1 auto; justify-content: center; }
  main.polished .sample-row { grid-template-columns: 1fr; }
  main.polished .filter-count { margin-left: 0; }
}
main.polished .chip-source-ct { background: #dbeafe; color: #1e40af; }
main.polished .chip-source-openphish { background: #fee2e2; color: #991b1b; }
main.polished .chip-source-generated { background: #dcfce7; color: #166534; }
main.polished .source-badges { display: flex; gap: 5px; flex-wrap: wrap; }
main.polished .feed-url { word-break: break-all; font-size: 12.5px; }
@media print {
  main.polished .toolbar, main.polished .sample-row, main.polished .filterbar { display: none !important; }
  main.polished .panel, main.polished .tablewrap, main.polished .card { box-shadow: none; }
  main.polished .tablewrap { max-height: none; overflow: visible; }
}
"""

def esc(x):
    return html.escape(str(x if x is not None else ""))

def layout(title, body, polished=False):
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PhishTrace - {esc(title)}</title>
<style>{CSS}</style></head><body>
<div class="topbar">
<header><h1>~/phish<span class="accent">trace</span></h1><span>Automated Footprinting &amp; ML-Based Detection of Look-Alike Phishing Domains</span></header>
<nav><a href="/">Home</a><a href="/run">Run a scan</a><a href="/check">Check a link</a><a href="/message">Email &amp; SMS</a><a href="/feeds">Threat feeds</a><a href="/watchlist">Watchlist</a></nav>
</div>
<main{' class="polished"' if polished else ''}>{body}</main>
<footer>Passive only: public DNS + WHOIS + URL-text ML scoring. Suspect sites are never visited.
ML output is a probability, not proof - a human reviews before any complaint is filed.</footer>
</body></html>"""

def known_brands():
    out = []
    for f in sorted(os.listdir(BASE)):
        if f.startswith("results_final_") and f.endswith(".csv"):
            out.append(f[len("results_final_"):-len(".csv")])
    return out

def lure_words_for(text):
    low = (text or "").lower()
    words = []
    for w in list(getattr(pt, "SENSITIVE_WORDS", [])) + EXTRA_LURE_WORDS:
        if w in low and w not in words:
            words.append(w)
    return words

def load_rows(name):
    path = os.path.join(BASE, f"results_final_{name}.csv")
    if not os.path.exists(path):
        return []
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    # Old CSVs have no lure_words column - compute it on the fly so
    # saved scans from earlier versions still render fully.
    for r in rows:
        if not r.get("lure_words"):
            r["lure_words"] = ", ".join(lure_words_for(r.get("candidate_domain", "")))
        for k in ("candidate_domain", "trick", "distance", "dns_status", "ip",
                  "created", "age_years", "registrar", "brand_owned",
                  "abuse_email", "ml_prob", "final_risk"):
            r.setdefault(k, "")
    return rows

def load_new_names(name):
    path = os.path.join(BASE, f"new_{name}.txt")
    if not os.path.exists(path):
        return set()
    with open(path) as f:
        return {line.strip() for line in f if line.strip()}

def counts_of(rows):
    c = Counter(r.get("final_risk", "") for r in rows)
    return {k: c.get(k, 0) for k in RISK_KEYS}

def bar_chart(title, items, total=None):
    """items: [(label, value, color)] -> simple CSS bar chart panel."""
    top = max([v for _, v, _ in items], default=0) or 1
    def value_label(v):
        return f"{v} ({round(100 * v / total)}%)" if total else str(v)
    bars = "".join(
        f'<div class="barrow"><span>{esc(label)}</span>'
        f'<div class="bartrack"><div class="barfill2" '
        f'style="width:{round(100 * v / top)}%;background:{color}"></div></div>'
        f'<b>{value_label(v)}</b></div>'
        for label, v, color in items)
    return f'<div class="panel"><h3>{esc(title)}</h3>{bars}</div>'

def risk_chart(rows, total=None):
    c = counts_of(rows)
    return bar_chart("Risk distribution",
                     [(k, c[k], RISK_COLOR[k]) for k in RISK_KEYS], total=total)

def trick_chart(rows, total=None):
    c = Counter(r.get("trick", "unknown") for r in rows)
    items = [(k, v, "#059669") for k, v in c.most_common(6)]
    return bar_chart("Imitation trick types", items or [("none", 0, "#059669")],
                     total=total)

def get_model():
    if MODEL["model"] is None and MODEL["error"] is None:
        try:
            m, f = pt.load_model()
            MODEL["model"], MODEL["features"] = m, f
        except Exception as e:
            MODEL["error"] = str(e)
    return MODEL["model"], MODEL["features"], MODEL["error"]

def ml_percent(prob):
    try:
        return round(float(prob) * 100)
    except (TypeError, ValueError):
        return None

# ----------------------------------------------------------------------
def page_home():
    brands = known_brands()
    all_rows = []
    for b in brands:
        all_rows.extend(load_rows(b))
    total_new = sum(len(load_new_names(b)) for b in brands)
    c = counts_of(all_rows)
    alive = sum(1 for r in all_rows if r.get("dns_status") == "ALIVE")
    cards = "".join(
        f'<div class="card" style="border-top-color:{color}"><b>{value}</b>'
        f'<small>{esc(label)}</small></div>'
        for label, value, color in [
            ("brands watched", len(brands), "#059669"),
            ("candidates checked", len(all_rows), "#2563eb"),
            ("alive look-alikes", alive, "#ea580c"),
            ("HIGH risk", c["HIGH"], "#dc2626"),
            ("NEW since last runs", total_new, "#16a34a"),
        ])
    if brands:
        rows_html = ""
        for b in brands:
            brows = load_rows(b)
            bc = counts_of(brows)
            newn = len(load_new_names(b))
            badge = f'<span class="newbadge">{newn} NEW</span>' if newn else ""
            rows_html += (
                f'<div class="scanrow"><span class="name">{esc(b)}.com</span>{badge}'
                f'<span class="note">{len(brows)} candidates | HIGH {bc["HIGH"]} | '
                f'MEDIUM {bc["MEDIUM"]} | WATCH {bc["WATCH"]}</span>'
                f'<a href="/results?brand={esc(b)}">results</a>'
                f'<a href="/report?brand={esc(b)}">report</a>'
                f'<a href="/download?brand={esc(b)}&amp;kind=pdf">PDF</a>'
                f'<a href="/run?brand={esc(b)}.com">rescan</a></div>')
        listing = f"<h2>Saved scans</h2>{rows_html}"
        charts = (f'<div class="grid2">{risk_chart(all_rows)}'
                  f'{trick_chart(all_rows)}</div>') if all_rows else ""
    else:
        listing = "<p class='note'>No scans saved yet - run your first scan.</p>"
        charts = ""
    body = f"""
<div class="hero">
<h2>Find look-alike phishing domains before victims do</h2>
<p>PhishTrace generates the names <b>around</b> a brand's real domain, verifies
which ones exist and who registered them, scores every name with an ML model,
and turns the findings into action: takedown drafts, a deployable blocklist,
and watchlist monitoring. It also checks suspicious links and Email/SMS
messages - all passively, without visiting any suspect site.</p>
<div class="flow"><span>01 Find</span><span>02 Verify</span><span>03 Report</span><span>04 Act</span><span>05 Watch</span></div>
</div>
<div class="cards">{cards}</div>
{charts}
<div class="stages">
<div class="stage"><b><span class="num">01</span> Find</b>Generates every one-letter imitation of the brand name</div>
<div class="stage"><b><span class="num">02</span> Verify</b>DNS existence, WHOIS age/owner, and an ML pattern score for <b>every</b> candidate, alive or not</div>
<div class="stage"><b><span class="num">03</span> Report</b>Presentable PDF report, CSV, and a written evidence report</div>
<div class="stage"><b><span class="num">04</span> Act</b>Registrar takedown drafts for HIGH/MEDIUM names and a hosts-format blocklist</div>
<div class="stage"><b><span class="num">05</span> Watch</b>Watchlist with NEW badges when fresh look-alikes appear between runs</div>
</div>
{listing}
<p style="margin-top:20px"><a class="btn" href="/run">Run a scan</a>
&nbsp;<a class="btn ghost" href="/check">Check a link</a>
&nbsp;<a class="btn ghost" href="/message">Email &amp; SMS analysis</a></p>"""
    return layout("Home", body)

def page_run(msg=""):
    body = f"""
<div class="panel form-panel">
<h2>Run a scan</h2>
<p>Type a brand domain. A full scan takes a few minutes - WHOIS lookups are
slow, and the tool pauses politely between them. Every candidate gets an ML
score and a lure-word flag, whether it resolves or not.</p>
<form method="get" action="/run">
<input type="text" name="brand" placeholder="e.g. icicibank.com" required>
<button type="submit">Start scan</button>
</form>
<p class='note'>{esc(msg)}</p>
</div>"""
    return layout("Run a scan", body, polished=True)

PROGRESS_JS = """
<script>
var brand = "__BRAND__";
function e(t) { return t.replace(/&/g, '&amp;').replace(/</g, '&lt;'); }
function tick() {
    fetch('/status?brand=' + brand)
    .then(function(r) { return r.json(); })
    .then(function(s) {
        document.getElementById('done').textContent = s.done;
        document.getElementById('total').textContent = s.total;
        document.getElementById('barfill').style.width =
            (s.total > 0 ? Math.round(100 * s.done / s.total) : 0) + '%';
        document.getElementById('log').innerHTML = s.log.slice(-14).map(e).join('\\n');
        if (s.running) { setTimeout(tick, 2000); }
        else { document.getElementById('donebox').innerHTML =
            '<a class="btn" href="/results?brand=' + brand + '">See results</a>'; }
    })
    .catch(function(err) { setTimeout(tick, 3000); });
}
tick();
</script>
"""

def page_progress(brand):
    st = RUNS.get(brand, {"running": False, "done": 0, "total": 0, "log": []})
    log = "\n".join(esc(l) for l in st["log"][-14:])
    body = f"""
<h2>Scanning {esc(brand)} ...</h2>
<p>Progress: <span id="done">{st['done']}</span> of <span id="total">{st['total']}</span> candidates checked</p>
<div class="bar"><div class="bar-fill" id="barfill"></div></div>
<div class="term">
<div class="term-bar"><span class="dot" style="background:#ff5f57"></span><span class="dot" style="background:#febc2e"></span><span class="dot" style="background:#28c840"></span>&nbsp;kali@phishtrace: ~/phishtrace - scan log</div>
<pre id="log">{log}</pre>
</div>
<p id="donebox"></p>
{PROGRESS_JS.replace("__BRAND__", esc(brand))}"""
    return layout("Scanning", body, polished=True)

def link_observations(url):
    p = urlparse(url if "://" in url else "http://" + url)
    host = (p.hostname or "").lower()
    obs = []
    obs.append("uses https" if p.scheme == "https" else "no https (plain http)")
    obs.append(f"address is {len(url)} characters long")
    if host.count(".") >= 3:
        obs.append(f"many dots in the host name ({host})")
    if "-" in host:
        obs.append(f"{host.count('-')} dash(es) in the host name")
    words = lure_words_for(url)
    if words:
        obs.append("lure words in the address: " + ", ".join(words))
    if "@" in url:
        obs.append("contains an @ symbol (can hide the real destination)")
    if host in SHORTENERS:
        obs.append("shortened URL - real destination is hidden")
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        obs.append("host is a raw IP address, not a named domain")
    for tld in RISKY_TLDS:
        if host.endswith(tld):
            obs.append(f"cheap/abused top-level domain ({tld})")
            break
    return host, words, obs

def verdict_for_prob(prob):
    if prob >= 0.70:
        return "looks like a phishing pattern", "chip-high"
    if prob >= 0.40:
        return "suspicious - be careful", "chip-medium"
    return "no strong phishing pattern", "chip-safe"

def page_check(url=""):
    result = ""
    if url:
        model, features_order, err = get_model()
        if model is None:
            result = (f"<div class='scorecard'><p>ML model could not be loaded: {esc(err)}</p>"
                      "<p class='note'>Start the app from ~/phishtrace with the venv active.</p></div>")
        else:
            prob = pt.ml_score(model, features_order, url, "")
            pct = round(prob * 100)
            verdict, cls = verdict_for_prob(prob)
            host, words, obs = link_observations(url)
            items = "".join(f"<li>{esc(o)}</li>" for o in obs)
            result = f"""
<div class="scorecard">
<div class="big">{pct}%</div>
<p><span class="chip {cls}">{esc(verdict)}</span></p>
<div class="bar"><div class="bar-fill" style="width:{pct}%"></div></div>
<p class='note'>ML phishing <b>probability</b> for this address pattern - not proof.
The model reads the address text only; it never visits the site. A one-letter
typo of a real brand can score low here; that family is caught by the brand
scan (edit distance + WHOIS), not by ML.</p>
<ul>{items}</ul>
</div>"""
    body = f"""
<div class="panel form-panel">
<h2>Check a link</h2>
<p>Paste a suspicious link. The ML model scores its address pattern instantly -
nothing is visited or downloaded.</p>
<form method="get" action="/check">
<input type="text" name="url" placeholder="e.g. http://secure-login-verify.example/signin" value="{esc(url)}" required style="width:520px">
<button type="submit">Check</button>
</form>
</div>
{result}"""
    return layout("Check a link", body, polished=True)

# ----------------------------------------------------------------------
# Email & SMS analysis
SAMPLE_PHISH = ("URGENT: Your ICICI Bank account will be blocked today. "
                "Verify KYC immediately at http://icici-verify-kyc.xyz/login "
                "and confirm your OTP to avoid suspension.")
SAMPLE_GENUINE = ("Dear customer, your account statement for this month is "
                  "ready. Please sign in through the official mobile app or "
                  "https://www.icicibank.com to view it. Never share your OTP.")
SAMPLE_EMAIL_PHISH = ("Subject: Action required - unusual sign-in detected\n\n"
                      "Dear customer, we detected an unusual sign-in to your "
                      "ICICI Bank account. Your account will be suspended "
                      "within 24 hours. Verify your identity immediately at "
                      "http://icicibank-secure-verify.xyz/login and confirm "
                      "your OTP to restore access.\n\nICICI Bank Security Team")
SAMPLE_EMAIL_GENUINE = ("Subject: Your monthly account statement is ready\n\n"
                        "Dear customer, your account statement for this month "
                        "is ready. Please sign in through the official mobile "
                        "app or https://www.icicibank.com to view it. Never "
                        "share your OTP or password with anyone.\n\n"
                        "ICICI Bank")

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>'\"\)\]]+|"
                    r"\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+"
                    r"(?:/[^\s<>'\"\)\]]*)?", re.I)

def extract_urls(text):
    found = []
    for m in URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(".,;")
        # Skip plain decimals / version-like tokens.
        if re.fullmatch(r"[\d.]+", u):
            continue
        if u not in found:
            found.append(u)
    return found

KNOWN_OFFICIAL_DOMAINS = {"icicibank.com", "hdfcbank.com", "sbi.co.in",
                          "onlinesbi.sbi", "axisbank.com", "kotak.com",
                          "paytm.com", "amazon.in", "amazon.com",
                          "google.com", "microsoft.com", "facebook.com",
                          "instagram.com"}

def registrable_domain(host):
    """Approximate registrable domain: www.icicibank.com -> icicibank.com,
    alerts.sbi.co.in -> sbi.co.in."""
    labels = [p for p in (host or "").lower().strip(".").split(".") if p]
    if len(labels) <= 2:
        return ".".join(labels)
    if labels[-2] in {"co", "com", "net", "org", "ac", "gov"} and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])

# "Never share your OTP" is a safety warning banks themselves print.
# Only an actual request to share/enter/send/confirm an OTP is a red flag.
OTP_WARNING_RE = re.compile(
    r"(never|do not|don't|dont|not)\s+(share|disclose|reveal|tell|give)"
    r"[^.]{0,30}\botp\b|\botp\b[^.]{0,30}(never|do not|don't|dont)\s+"
    r"(share|disclose|reveal)", re.I)
OTP_ASK_RE = re.compile(
    r"(share|enter|send|confirm|tell|provide|submit|type|give|verify with)"
    r"[^.]{0,30}\botp\b|\botp\b[^.]{0,30}(share|enter|send|confirm|submit)",
    re.I)

def analyse_message(text, sender=""):
    """Return dict with verdict, score points, reasons, link rows."""
    model, features_order, err = get_model()
    urls = extract_urls(text)
    low = (text or "").lower()
    urgency = [w for w in URGENCY_WORDS if w in low]
    # An OTP safety warning ("never share your OTP") is not urgency.
    otp_warning = bool(OTP_WARNING_RE.search(text or ""))
    otp_ask = bool(OTP_ASK_RE.search(
        OTP_WARNING_RE.sub(" ", text or "")))
    if otp_warning and not otp_ask:
        urgency = [w for w in urgency if w != "otp"]
    points = 0
    reasons = []
    link_rows = []
    for u in urls:
        host, words, obs = link_observations(u)
        prob = None
        if model is not None:
            try:
                prob = pt.ml_score(model, features_order,
                                   u if "://" in u else "http://" + u, "")
            except Exception:
                prob = None
        link_rows.append({"url": u, "host": host, "prob": prob,
                          "lure_words": words, "observations": obs})
        if prob is not None and prob >= 0.70:
            points += 40
            reasons.append(f"Link {host} has a high ML phishing probability "
                           f"({round(prob * 100)}%).")
        elif prob is not None and prob >= 0.40:
            points += 20
            reasons.append(f"Link {host} has a suspicious ML probability "
                           f"({round(prob * 100)}%).")
        if words:
            points += 10
            reasons.append(f"Link {host} contains lure words: {', '.join(words)}.")
        if host in SHORTENERS:
            points += 15
            reasons.append(f"Link {host} is a URL shortener - destination hidden.")
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
            points += 20
            reasons.append("A link points to a raw IP address instead of a domain.")
        if u.lower().startswith("http://"):
            points += 5
            reasons.append(f"Link {host} uses plain http, not https.")
    if urgency:
        points += min(10 + 5 * len(urgency), 30)
        reasons.append("Pressure/urgency words in the message: "
                       + ", ".join(sorted(set(urgency))) + ".")
    if otp_ask:
        points += 20
        reasons.append("Message asks you to share/enter/confirm an OTP - "
                       "banks never ask customers to do that.")
    if otp_warning and not otp_ask:
        points -= 10
        reasons.append("Safe signal: message warns never to share your OTP, "
                       "as genuine bank messages do.")
    if re.search(r"official\s+(mobile\s+)?app|official\s+website", low):
        points -= 10
        reasons.append("Safe signal: message directs you to the official "
                       "app/website instead of pushing an unknown link.")
    if re.search(r"\bdear\s+(customer|user|valued customer)\b", low):
        # Weak signal only - genuine bank messages use it too.
        points += 5
        reasons.append("Generic greeting ('Dear customer') - weak signal, "
                       "common in both genuine and phishing messages.")
    # Sender mismatch heuristic (honest label: a heuristic, not proof).
    sender_low = (sender or "").lower().strip()
    if sender_low:
        sender_domain = ""
        m = re.search(r"@([a-z0-9.-]+)", sender_low)
        if m:
            sender_domain = m.group(1)
        brand_tokens = ["icici", "sbi", "hdfc", "axis", "paytm", "amazon",
                        "google", "microsoft", "facebook", "instagram",
                        "bank", "kyc", "support", "security"]
        claimed = [t for t in brand_tokens if t in sender_low]
        if claimed and sender_domain and not any(t in sender_domain for t in claimed):
            points += 25
            reasons.append(f"Sender claims '{', '.join(claimed)}' but the sender "
                           f"domain is {sender_domain} - possible spoofing.")
        elif claimed and not sender_domain and re.search(r"\d{5,}", sender_low):
            points += 10
            reasons.append("Sender looks like a plain phone number while claiming "
                           "to be an organisation.")
        link_domains = {registrable_domain(r["host"]) for r in link_rows}
        sender_reg = registrable_domain(sender_domain)
        # Matching alone is not trust if the shared domain itself looks
        # like a lure (attacker controls both sender and link then).
        sender_looks_clean = sender_reg and not any(
            sender_reg.endswith(t) for t in RISKY_TLDS) and not lure_words_for(
            sender_reg)
        if sender_reg and sender_reg in link_domains and sender_looks_clean:
            points -= 15
            reasons.append(f"Safe signal: link domain matches the sender "
                           f"domain ({sender_reg}).")
        elif sender_domain and link_domains:
            reasons.append(f"Sender domain ({sender_domain}) differs from link "
                           f"domain(s) - check carefully.")
    official_links = sorted({registrable_domain(r["host"]) for r in link_rows}
                            & KNOWN_OFFICIAL_DOMAINS)
    if official_links:
        points -= 15
        reasons.append("Safe signal: link uses a known official domain ("
                       + ", ".join(official_links) + ").")
    if not urls:
        reasons.append("No links found in the message.")
    points = max(points, 0)
    if points >= 60:
        verdict, cls = "PHISHING", "phishing"
    elif points >= 30:
        verdict, cls = "SUSPICIOUS", "suspicious"
    else:
        verdict, cls = "SAFE", "safe"
    return {"verdict": verdict, "class": cls, "points": points,
            "reasons": reasons, "links": link_rows, "urgency": urgency,
            "model_error": err if model is None else None}

def page_message(text="", sender="", analyse=True):
    result = ""
    if text and analyse:
        a = analyse_message(text, sender)
        reasons = "".join(f"<li>{esc(r)}</li>" for r in a["reasons"]) or \
            "<li>No strong phishing indicators found.</li>"
        link_trs = ""
        for r in a["links"]:
            pct = ml_percent(r["prob"])
            pct_txt = f"{pct}%" if pct is not None else "model unavailable"
            lure = (f'<span class="chip chip-lure">{esc(", ".join(r["lure_words"]))}</span>'
                    if r["lure_words"] else "-")
            link_trs += (f"<tr><td>{esc(r['url'])}</td><td>{esc(r['host'])}</td>"
                         f"<td class='num'>{esc(pct_txt)}</td><td>{lure}</td></tr>")
        links_html = ""
        if a["links"]:
            links_html = f"""
<h3>Links found ({len(a['links'])})</h3>
<div class="tablewrap"><table class="compact">
<thead><tr><th>URL</th><th>Host</th><th class="num">ML probability</th><th>Lure words</th></tr></thead>
<tbody>{link_trs}</tbody></table></div>"""
        result = f"""
<div class="verdict {a['class']}">
<div class="big">{esc(a['verdict'])}</div>
<p>Risk points: {a['points']} &nbsp;|&nbsp; Heuristic + ML assessment of the
message text and its links. This is an indicator, not proof - verify through
official channels before acting.</p>
</div>
<h3>Why</h3>
<div class="panel"><ul>{reasons}</ul></div>
{links_html}
<h3>Message analysed</h3>
<div class="msgpreview">{esc(text)}</div>"""
    body = f"""
<div class="panel form-panel">
<h2>Email &amp; SMS analysis</h2>
<p>Paste a suspicious email or SMS. PhishTrace extracts the links, scores each
link's address pattern with the ML model, flags lure and urgency words, checks
for sender mismatch, and gives a plain-language verdict. Nothing is visited.</p>
<div class="sample-row">
<a class="btn ghost" href="/message?sample=phish">Load sample phishing SMS</a>
<a class="btn ghost" href="/message?sample=genuine">Load sample genuine SMS</a>
<a class="btn ghost" href="/message?sample=email-phish">Load sample phishing email</a>
<a class="btn ghost" href="/message?sample=email-genuine">Load sample genuine email</a>
</div>
<form method="post" action="/message">
<p><input type="text" name="sender" placeholder="Sender (optional) e.g. ICICI Bank &lt;alerts@icici-verify.xyz&gt;" value="{esc(sender)}" style="width:640px"></p>
<p><textarea name="text" placeholder="Paste the full email or SMS text here..." required>{esc(text)}</textarea></p>
<button type="submit">Analyse message</button>
</form>
</div>
{result}"""
    return layout("Email & SMS analysis", body, polished=True)


# ----------------------------------------------------------------------
# Threat feeds: Certificate Transparency (crt.sh) + OpenPhish, combined
# with our own generated look-alike variants into one candidate pool.
#   Generated  - names we predict (one-letter variants of the brand)
#   CT         - new HTTPS certificates for look-alike names, from the
#                public Certificate Transparency register (crt.sh).
#                Early warning: often visible before a campaign starts.
#   OpenPhish  - real phishing URLs reported by the community feed.
#                Confirmation: attacks already seen in the wild.
# Passive only: feed text and certificate records are read; suspect
# sites are NEVER visited. Results are cached per brand so an offline
# demo still shows the last fetched data, labelled with its timestamp.
FEED_CACHE_TTL = 6 * 3600  # seconds; crt.sh rate-limits heavy querying
FEED_LIMIT = 200           # max rows kept per external source

def _fetch_text(url, timeout=15, attempts=3):
    """Fetch feed text, retrying transient crt.sh/feed failures.

    crt.sh commonly returns 429 (rate-limited) or 502/503 when a query
    is broad or the service is busy. Retry those (and timeouts) up to
    three attempts total, waiting 2s then 5s between attempts. Other
    HTTP errors fail immediately so real problems are not hidden.
    """
    retry_delays = (2, 5)
    for attempt in range(attempts):
        req = urllib.request.Request(
            url, headers={"User-Agent": "PhishTrace/7 (passive brand monitoring)",
                          "Accept": "application/json, text/plain, */*"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code not in (429, 502, 503) or attempt == attempts - 1:
                raise
        except (TimeoutError, urllib.error.URLError) as e:
            reason = getattr(e, "reason", e)
            is_timeout = isinstance(reason, TimeoutError) or \
                "timed out" in str(reason).lower() or \
                "timeout" in str(reason).lower()
            if not is_timeout or attempt == attempts - 1:
                raise
        time.sleep(retry_delays[min(attempt, len(retry_delays) - 1)])

def _brand_parts(brand):
    """'https://www.icicibank.com/x' -> ('icicibank.com', 'icicibank')."""
    b = (brand or "").strip().lower()
    b = re.sub(r"^https?://", "", b).split("/")[0].split("?")[0]
    b = b[4:] if b.startswith("www.") else b
    b = re.sub(r"[^a-z0-9.-]", "", b).strip(".-")
    if b and "." not in b:
        b += ".com"
    token = re.sub(r"[^a-z0-9]", "", b.split(".")[0]) if b else ""
    return b, token

def _feed_domain_match(host, brand, token):
    """True if host looks like it targets the brand: contains the brand
    token, or its registrable label is within edit distance 2. The
    official brand domain and its subdomains never match."""
    host = (host or "").lower().strip().strip(".")
    if host.startswith("*."):
        host = host[2:]
    if not host or "." not in host:
        return False
    if host == brand or host.endswith("." + brand):
        return False
    if registrable_domain(host) == brand:
        return False
    if token and token in re.sub(r"[^a-z0-9]", "", host):
        return True
    label = registrable_domain(host).split(".")[0]
    try:
        return bool(token) and pt.edit_distance(token, label) <= 2
    except Exception:
        return False

def parse_ct_entries(entries, brand, token):
    """crt.sh JSON list -> {domain: {issuer, not_before}} unique domains."""
    out = {}
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        names = []
        for field in ("name_value", "common_name"):
            for n in str(e.get(field) or "").splitlines():
                n = n.strip().lower()
                if n and n not in names:
                    names.append(n)
        for host in names:
            clean = host[2:] if host.startswith("*.") else host
            if not _feed_domain_match(clean, brand, token):
                continue
            dom = registrable_domain(clean)
            rec = {"domain": dom, "host": clean,
                   "issuer": str(e.get("issuer_name") or "").strip(),
                   "not_before": str(e.get("not_before") or "")[:10]}
            # Keep the most recent certificate seen for the domain.
            if dom not in out or rec["not_before"] > out[dom]["not_before"]:
                out[dom] = rec
    rows = sorted(out.values(), key=lambda r: r["not_before"], reverse=True)
    return rows[:FEED_LIMIT]

def parse_openphish(text, brand, token):
    """OpenPhish feed.txt lines -> {domain: {url, host}} unique domains.
    URL text only - nothing is visited."""
    out = {}
    for line in (text or "").splitlines():
        url = line.strip()
        if not url:
            continue
        host = (urlparse(url if "://" in url else "http://" + url).hostname
                or "").lower()
        if not _feed_domain_match(host, brand, token):
            continue
        dom = registrable_domain(host)
        if dom not in out:
            out[dom] = {"domain": dom, "host": host, "url": url, "count": 1}
        else:
            out[dom]["count"] += 1
    return sorted(out.values(), key=lambda r: r["domain"])[:FEED_LIMIT]

def _generated_domains(brand, token):
    """Same candidate generation as a scan: variants + alternate TLDs."""
    suffix = brand.partition(".")[2] or "com"
    out = {}
    try:
        variants = pt.generate_variants(token)
    except Exception:
        variants = {}
    for v, trick in sorted(variants.items()):
        out[f"{v}.{suffix}"] = trick
    for alt in ("com", "in", "co", "net", "org"):
        if alt != suffix:
            out[f"{token}.{alt}"] = "same name, different ending"
    out.pop(brand, None)
    return out

def _feeds_cache_path(token):
    safe = re.sub(r"[^a-z0-9]", "", token or "")
    return os.path.join(BASE, f"feeds_cache_{safe}.json")

def collect_feeds(brand, refresh=False):
    """Merge Generated + CT + OpenPhish into one deduped candidate pool.
    Returns (rows, meta). Live fetch first (unless fresh cache), cache
    fallback offline, honest notes either way."""
    brand, token = _brand_parts(brand)
    # Attackers often drop the generic suffix: icicibank.com is imitated
    # as icici-verify.xyz, so OpenPhish matching uses the distinctive
    # part (icici). crt.sh is queried with the FULL brand token
    # (icicibank): the stripped query (%icici%) is too broad and
    # crt.sh answers 502/429, while %icicibank% returns quickly.
    search_token = token
    for suffix in ("bank", "finance", "financial", "online", "official"):
        if token.endswith(suffix) and len(token) - len(suffix) >= 3:
            search_token = token[:-len(suffix)]
            break
    meta = {"brand": brand, "token": token, "search_token": search_token, "notes": [], "fetched_at": "",
            "from_cache": False, "ct": 0, "openphish": 0, "generated": 0}
    if not token:
        meta["notes"].append("Type a brand domain, e.g. icicibank.com.")
        return [], meta
    cache_path = _feeds_cache_path(token)
    cache = {}
    if os.path.exists(cache_path):
        try:
            with open(cache_path) as f:
                cache = json.load(f)
        except Exception:
            cache = {}
    ct_rows = cache.get("ct") or []
    op_rows = cache.get("openphish") or []
    cache_age = time.time() - float(cache.get("fetched_epoch") or 0)
    if cache and not refresh and cache_age < FEED_CACHE_TTL:
        meta["from_cache"] = True
        meta["fetched_at"] = cache.get("fetched_at", "")
        meta["notes"].append(
            f"Showing cached feed data from {meta['fetched_at']} "
            f"(cache refreshes after 6 hours, or use Refresh now). "
            f"crt.sh rate-limits frequent queries.")
    else:
        ct_ok = op_ok = False
        ct_failed = op_failed = False
        try:
            raw = _fetch_text(
                f"https://crt.sh/?q=%25{quote(token)}%25&output=json")
            ct_rows = parse_ct_entries(json.loads(raw), brand, token)
            ct_ok = True
        except Exception:
            ct_failed = True
            ct_rows = cache.get("ct") or []
        try:
            op_rows = parse_openphish(
                _fetch_text("https://openphish.com/feed.txt"), brand, search_token)
            op_ok = True
        except Exception:
            op_failed = True
            op_rows = cache.get("openphish") or []
        if ct_ok or op_ok:
            # Cache whatever succeeded. Only a fully successful fetch
            # resets the 6-hour TTL; a partial success keeps the old
            # timestamp so the failed source is retried next load,
            # while its last good rows remain available as fallback.
            now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            full = ct_ok and op_ok
            meta["fetched_at"] = now if full else cache.get("fetched_at", now)
            try:
                with open(cache_path, "w") as f:
                    json.dump({"brand": brand,
                               "fetched_at": meta["fetched_at"],
                               "fetched_epoch": time.time() if full else
                               float(cache.get("fetched_epoch") or 0),
                               "ct": ct_rows, "openphish": op_rows}, f)
            except Exception:
                pass
        if ct_failed or op_failed:
            problems = []
            if ct_failed:
                problems.append("crt.sh is busy or rate-limited right now")
            if op_failed:
                problems.append("the OpenPhish feed could not be reached")
            note = ("Live fetch problem: " + " and ".join(problems) +
                    ". Please retry later with Refresh now.")
            if cache:
                meta["from_cache"] = True
                meta["fetched_at"] = cache.get("fetched_at", "")
                note += (f" Showing cached data from "
                         f"{meta['fetched_at']} where available, plus "
                         f"generated variants below.")
            elif ct_ok or op_ok:
                note += (" Showing the feed that did load, plus "
                         "generated variants below.")
            else:
                note += (" No cached data yet. Generated variants "
                         "below still work offline.")
            meta["notes"].append(note)
    generated = _generated_domains(brand, token)
    pool = {}
    def _row(dom):
        return pool.setdefault(dom, {"domain": dom, "sources": [],
                                     "issuer": "", "not_before": "",
                                     "url": "", "url_count": 0, "trick": ""})
    for dom, trick in generated.items():
        r = _row(dom)
        r["sources"].append("Generated")
        r["trick"] = trick
    for rec in ct_rows:
        r = _row(rec["domain"])
        if "CT" not in r["sources"]:
            r["sources"].append("CT")
        r["issuer"], r["not_before"] = rec.get("issuer", ""), rec.get("not_before", "")
    for rec in op_rows:
        r = _row(rec["domain"])
        if "OpenPhish" not in r["sources"]:
            r["sources"].append("OpenPhish")
        r["url"], r["url_count"] = rec.get("url", ""), rec.get("count", 1)
    model, features_order, _err = get_model()
    rows = list(pool.values())
    for r in rows:
        prob = None
        if model is not None:
            try:
                prob = pt.ml_score(model, features_order,
                                   r["url"] or f"https://{r['domain']}", token)
            except Exception:
                prob = None
        r["ml_prob"] = prob
        # Real-world sightings first, then newest certificates, then ML.
        r["_sort"] = (0 if "OpenPhish" in r["sources"] else
                      1 if "CT" in r["sources"] else 2,
                      r["domain"])
    rows.sort(key=lambda r: r["_sort"])
    meta.update({"ct": len(ct_rows), "openphish": len(op_rows),
                 "generated": len(generated), "combined": len(rows)})
    return rows, meta

FEEDS_JS = """
<script>
var activeSource = "";
function applySourceFilter() {
    var rows = document.querySelectorAll('#feedstable tbody tr');
    var shown = 0;
    rows.forEach(function(r) {
        var show = !activeSource ||
            (' ' + r.getAttribute('data-sources') + ' ')
                .indexOf(' ' + activeSource + ' ') !== -1;
        r.style.display = show ? '' : 'none';
        if (show) { shown++; }
    });
    document.querySelectorAll('.filter-chip[data-source]').forEach(function(c) {
        var on = c.getAttribute('data-source') === activeSource;
        c.classList.toggle('active', on);
        c.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    var fc = document.getElementById('feeds-count');
    if (fc) { fc.textContent = 'Showing ' + shown + ' of ' + rows.length + ' domains'; }
}
function filterSource(src) {
    activeSource = (src && activeSource !== src) ? src : "";
    applySourceFilter();
}
applySourceFilter();
</script>
"""

def page_feeds(brand="", refresh=False):
    brand_clean, token = _brand_parts(brand)
    form = f"""
<div class="panel form-panel">
<h2>Threat feeds</h2>
<p>Real-world sources combined with our own generation. <b>Generated</b> =
look-alike names we predict. <b>CT</b> = new HTTPS certificates for
look-alike names in the public Certificate Transparency register (crt.sh) -
early warning, often before a campaign. <b>OpenPhish</b> = real phishing
URLs already reported to the community feed - attacks seen in the wild.
Feed text only; suspect sites are never visited.</p>
<form method="get" action="/feeds">
<input type="text" name="brand" placeholder="e.g. icicibank.com"
 value="{esc(brand_clean)}" required>
<button type="submit">Check feeds</button>
</form>
</div>"""
    if not token:
        return layout("Threat feeds", form, polished=True)
    rows, meta = collect_feeds(brand_clean, refresh=refresh)
    notes = "".join(f"<li>{esc(n)}</li>" for n in meta["notes"])
    notes += ("<li>Limits, honestly: CT only sees domains that got an HTTPS "
              "certificate; crt.sh can be slow or rate-limit queries. The "
              "free OpenPhish feed is a sample of reported URLs, not every "
              "phishing site. A listing is evidence to review, not proof "
              "of guilt - ML% is a pattern probability.</li>")
    cards = "".join(
        f'<div class="card"><b>{v}</b><small>{esc(k)}</small></div>'
        for k, v in [("Combined domains", meta["combined"]),
                     ("CT certificates", meta["ct"]),
                     ("OpenPhish reports", meta["openphish"]),
                     ("Generated variants", meta["generated"])])
    chips = "".join(
        f'<button type="button" class="filter-chip" data-source="{esc(src)}" '
        f'aria-pressed="false" onclick="filterSource(\'{esc(src)}\')">'
        f'{esc(label)} <span class="fcount">({count})</span></button>'
        for src, label, count in
        [("", "All", meta["combined"]), ("CT", "CT", meta["ct"]),
         ("OpenPhish", "OpenPhish", meta["openphish"]),
         ("Generated", "Generated", meta["generated"])])
    badge_cls = {"CT": "chip-source-ct", "OpenPhish": "chip-source-openphish",
                 "Generated": "chip-source-generated"}
    trs = ""
    for r in rows:
        badges = "".join(
            f'<span class="chip {badge_cls[s]}">{esc(s)}</span>'
            for s in r["sources"])
        detail = []
        if "CT" in r["sources"]:
            detail.append("Certificate: " + esc(r["not_before"] or "date unknown")
                          + (" - " + esc(r["issuer"]) if r["issuer"] else ""))
        if "OpenPhish" in r["sources"]:
            extra = (f" (+{r['url_count'] - 1} more URLs)"
                     if r["url_count"] > 1 else "")
            detail.append(f'Reported URL: <span class="feed-url">'
                          f'{esc(r["url"])}</span>{esc(extra)}')
        if r["trick"]:
            detail.append("Generated: " + esc(r["trick"]))
        pct = ml_percent(r["ml_prob"])
        ml_cell = "-" if pct is None else (
            f"{pct}%<div class='mlbar'><div style='width:{pct}%'></div></div>")
        trs += (f'<tr data-sources="{esc(" ".join(r["sources"]))}">'
                f'<td>{esc(r["domain"])}</td>'
                f'<td><div class="source-badges">{badges}</div></td>'
                f'<td>{"<br>".join(detail) or "-"}</td>'
                f'<td class="num">{ml_cell}</td></tr>')
    fetched = (f" Feed data: {esc(meta['fetched_at'])}"
               f"{' (cached)' if meta['from_cache'] else ''}."
               if meta["fetched_at"] else "")
    body = f"""{form}
<h2>Combined pool - {esc(brand_clean)}</h2>
<p class="note">One deduped list: a domain found by two sources carries
both badges - that overlap is the strongest signal.{fetched}
<a href="/feeds?brand={esc(brand_clean)}&amp;refresh=1">Refresh now</a></p>
<div class="cards">{cards}</div>
<div class="filterbar">
<span class="filter-label">Filter by source:</span>
<div class="filter-chips">{chips}
<span class="filter-count" id="feeds-count"></span></div>
</div>
<div class="tablewrap">
<table id="feedstable">
<thead><tr><th>Domain</th><th>Source</th><th>Evidence</th>
<th class="num">ML prob.</th></tr></thead>
<tbody>{trs}</tbody>
</table>
</div>
<h3>Notes and limits</h3>
<div class="panel"><ul>{notes}</ul></div>
{FEEDS_JS}"""
    return layout("Threat feeds", body, polished=True)

# ----------------------------------------------------------------------
FILTER_JS = """
<script>
var activeRisk = "";
function syncFilterUI() {
    document.querySelectorAll('.filter-chip').forEach(function(ch) {
        var on = ch.getAttribute('data-filter-risk') === activeRisk;
        ch.classList.toggle('active', on);
        ch.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    document.querySelectorAll('.card[data-risk-card]').forEach(function(c) {
        c.classList.toggle('active',
            c.getAttribute('data-risk-card') === activeRisk && activeRisk !== "");
    });
}
function applyFilter() {
    var q = document.getElementById('search').value.toLowerCase();
    var aliveOnly = document.getElementById('filter-alive').checked;
    var lureOnly = document.getElementById('filter-lure').checked;
    var rows = document.querySelectorAll('#resultstable tbody tr');
    var shown = 0;
    rows.forEach(function(r) {
        var show = (!activeRisk || r.getAttribute('data-risk') === activeRisk)
            && (!q || r.textContent.toLowerCase().indexOf(q) !== -1)
            && (!aliveOnly || r.getAttribute('data-alive') === '1')
            && (!lureOnly || r.getAttribute('data-lure') === '1');
        r.style.display = show ? '' : 'none';
        if (show) { shown++; }
    });
    var fc = document.getElementById('filter-count');
    if (fc) { fc.textContent = 'Showing ' + shown + ' of ' + rows.length + ' candidates'; }
    syncFilterUI();
}
function filterRisk(risk, el) {
    activeRisk = (risk && activeRisk !== risk) ? risk : "";
    applyFilter();
}
function resetFilters() {
    activeRisk = "";
    document.getElementById('search').value = "";
    document.getElementById('filter-alive').checked = false;
    document.getElementById('filter-lure').checked = false;
    applyFilter();
}
applyFilter();
</script>
"""

def page_results(brand):
    name = brand.split(".")[0]
    rows = load_rows(name)
    if not rows:
        return layout("Results", f"<div class='panel empty-state'><h2>No saved scan for {esc(brand)}</h2>"
                                   f"<p><a href='/run'>Run one</a></p></div>", polished=True)
    new_names = load_new_names(name)
    c = counts_of(rows)
    alive = sum(1 for r in rows if r.get("dns_status") == "ALIVE")
    cards = "".join(
        f'<div class="card" tabindex="0" role="button" data-risk-card="{esc(k)}" '
        f'style="border-top-color:{RISK_COLOR[k]}" '
        f'onclick="filterRisk(\'{esc(k)}\', this)"><b>{c[k]}</b>'
        f'<small>{esc(k)}</small>'
        f'<span class="card-ctx">{round(100 * c[k] / len(rows)) if rows else 0}% '
        f'of {len(rows)} candidates</span></div>' for k in RISK_KEYS)
    rows_sorted = sorted(rows, key=lambda r: (RISK_ORDER.get(r["final_risk"], 9),
                                              r["candidate_domain"]))
    trs = ""
    for r in rows_sorted:
        badge = '<span class="newbadge">NEW</span>' if r["candidate_domain"] in new_names else ""
        pct = ml_percent(r.get("ml_prob"))
        if pct is None:
            ml_cell = "-"
        else:
            ml_cell = (f"{pct}%<div class='mlbar'><div style='width:{pct}%'></div></div>")
        lure = (f'<span class="chip chip-lure">{esc(r["lure_words"])}</span>'
                if r.get("lure_words") else "-")
        action = ""
        if r["final_risk"] in ("HIGH", "MEDIUM"):
            action = (f'<a href="/takedown?brand={esc(name)}&amp;domain='
                      f'{quote(r["candidate_domain"])}">takedown draft</a>')
        trs += (f"<tr data-risk=\"{esc(r['final_risk'])}\" "
                f"data-alive=\"{'1' if r.get('dns_status') == 'ALIVE' else '0'}\" "
                f"data-lure=\"{'1' if r.get('lure_words') else '0'}\">"
                f"<td>{esc(r['candidate_domain'])}{badge}</td><td>{esc(r['trick'])}</td>"
                f"<td>{esc(r['dns_status'])}</td><td>{esc(r['created']) or '-'}</td>"
                f"<td class='num'>{esc(r['age_years']) or '-'}</td><td>{esc(r['registrar']) or '-'}</td>"
                f"<td>{esc(r['brand_owned'])}</td><td class='num'>{ml_cell}</td><td>{lure}</td>"
                f"<td><span class='chip {RISK_CLASS.get(r['final_risk'], 'chip-low')}'>"
                f"{esc(r['final_risk'])}</span></td><td>{action}</td></tr>")
    actionable = [r for r in rows_sorted if r["final_risk"] in ("HIGH", "MEDIUM")]
    if actionable:
        packs = "".join(
            f"<div class='term'><div class='term-bar'>takedown evidence - "
            f"{esc(r['candidate_domain'])}</div><pre>{esc(takedown_text(brand, r))}</pre></div>"
            f"<p><a class='btn ghost' href='/takedown?brand={esc(name)}&amp;domain="
            f"{quote(r['candidate_domain'])}'>Download takedown draft</a></p>"
            for r in actionable)
    else:
        packs = ("<p class='note'>No HIGH or MEDIUM-risk domains in this scan - "
                 "nothing to file. WATCH names stay on the watchlist.</p>")
    chip_labels = {"SAFE - brand-owned": "SAFE"}
    filter_chips = (
        f'<button type="button" class="filter-chip active" data-filter-risk="" '
        f'aria-pressed="true" onclick="filterRisk(\'\', this)">All '
        f'<span class="fcount">({len(rows)})</span></button>' + "".join(
            f'<button type="button" class="filter-chip" data-filter-risk="{esc(k)}" '
            f'aria-pressed="false" onclick="filterRisk(\'{esc(k)}\', this)">'
            f'{esc(chip_labels.get(k, k))} <span class="fcount">({c[k]})</span></button>'
            for k in RISK_KEYS))
    body = f"""
<h2>Results - {esc(brand)}</h2>
<p class='note'>{len(rows)} candidates checked | {alive} alive | ML probability
computed for every candidate (pattern score, not proof) | use the Filter bar below (cards filter too).</p>
<div class="cards">{cards}</div>
<div class="grid2">{risk_chart(rows, total=len(rows))}{trick_chart(rows, total=len(rows))}</div>
<div class="filterbar">
<span class="filter-label">Filter:</span>
<div class="filter-chips">{filter_chips}</div>
<div class="filter-controls">
<label><input type="checkbox" id="filter-alive" onchange="applyFilter()"> Alive only</label>
<label><input type="checkbox" id="filter-lure" onchange="applyFilter()"> Lure words only</label>
<input type="text" id="search" placeholder="search candidates..." oninput="applyFilter()">
<button type="button" class="ghost" onclick="resetFilters()">Clear filters</button>
<span class="filter-count" id="filter-count"></span>
</div>
</div>
<div class="toolbar">
<a class="btn" href="/download?brand={esc(name)}&amp;kind=pdf">Download PDF report</a>
<a class="btn ghost" href="/download?brand={esc(name)}&amp;kind=csv">CSV</a>
<a class="btn ghost" href="/download?brand={esc(name)}&amp;kind=report">Text report</a>
<a class="btn ghost" href="/download?brand={esc(name)}&amp;kind=blocklist">Blocklist</a>
<a class="btn ghost" href="/run?brand={esc(brand)}">Rescan</a>
</div>
<div class="tablewrap">
<table id="resultstable">
<thead><tr><th>Candidate</th><th>Trick</th><th>DNS</th><th>Created</th><th class="num">Age (yrs)</th>
<th>Registrar</th><th>Brand-owned</th><th class="num">ML prob.</th><th>Lure words</th>
<th>Final risk</th><th>Action</th></tr></thead>
<tbody>
{trs}
</tbody>
</table>
</div>
<h2>Takedown evidence pack</h2>
{packs}
<p class='note'>Full written report: <a href="/report?brand={esc(name)}">report_{esc(name)}.txt</a>
| <a href="/watchlist">Watchlist</a></p>
{FILTER_JS}"""
    return layout("Results", body, polished=True)

def page_watchlist():
    brands = known_brands()
    if not brands:
        body = ("<div class='panel empty-state'><h2>Watchlist</h2>"
                "<p class='note'>No brands watched yet. "
                "Run a scan and the brand appears here automatically.</p>"
                "<p><a class='btn' href='/run'>Run a scan</a></p></div>")
        return layout("Watchlist", body, polished=True)
    trs = ""
    for b in brands:
        rows = load_rows(b)
        c = counts_of(rows)
        new_names = sorted(load_new_names(b))
        badge = (f'<span class="newbadge">{len(new_names)} NEW</span>'
                 if new_names else "-")
        new_list = esc(", ".join(new_names)) if new_names else "-"
        trs += (f"<tr><td><b>{esc(b)}.com</b></td><td class='num'>{len(rows)}</td>"
                f"<td class='num'>{c['HIGH']}</td><td class='num'>{c['MEDIUM']}</td>"
                f"<td class='num'>{c['LOW']}</td>"
                f"<td class='num'>{c['SAFE - brand-owned']}</td>"
                f"<td class='num'>{c['WATCH']}</td>"
                f"<td>{badge}<br><span class='note'>{new_list}</span></td>"
                f"<td><a href='/results?brand={esc(b)}'>results</a> | "
                f"<a href='/download?brand={esc(b)}&amp;kind=pdf'>PDF</a> | "
                f"<a href='/run?brand={esc(b)}.com'>rescan</a></td></tr>")
    body = f"""
<h2>Watchlist</h2>
<p>Every scanned brand is watched. Rescan a brand and any look-alike that is
alive now but was not alive in the previous run is flagged <b>NEW</b> - that
is the monitoring signal for fresh phishing registrations.</p>
<div class="tablewrap"><table class="compact">
<thead><tr><th>Brand</th><th class="num">Checked</th><th class="num">HIGH</th>
<th class="num">MEDIUM</th><th class="num">LOW</th>
<th class="num">SAFE</th><th class="num">WATCH</th><th>NEW since last run</th>
<th>Actions</th></tr></thead>
<tbody>{trs}</tbody></table></div>
<p style="margin-top:16px"><a class="btn" href="/run">Watch a new brand</a></p>"""
    return layout("Watchlist", body, polished=True)

def page_report(brand):
    name = brand.split(".")[0]
    path = os.path.join(BASE, f"report_{name}.txt")
    if not os.path.exists(path):
        return layout("Report", "<div class='panel empty-state'><h2>No report saved for this brand yet.</h2></div>", polished=True)
    with open(path) as f:
        text = f.read()
    body = f"""
<h2>Report - {esc(name)}</h2>
<div class="toolbar">
<a class="btn" href="/download?brand={esc(name)}&amp;kind=pdf">Download PDF report</a>
<a class="btn ghost" href="/download?brand={esc(name)}&amp;kind=report">Download text report</a>
<a class="btn ghost" href="/download?brand={esc(name)}&amp;kind=blocklist">Blocklist</a>
</div>
<div class="term">
<div class="term-bar"><span class="dot" style="background:#ff5f57"></span><span class="dot" style="background:#febc2e"></span><span class="dot" style="background:#28c840"></span>&nbsp;kali@phishtrace: ~/phishtrace - report_{esc(name)}.txt</div>
<pre>{esc(text)}</pre>
</div>"""
    return layout("Report", body, polished=True)

# ----------------------------------------------------------------------
# Action layer: takedown drafts + blocklist
def takedown_text(brand, r):
    pct = ml_percent(r.get("ml_prob"))
    pct_txt = f"{pct}%" if pct is not None else "not scored"
    to_line = r.get("abuse_email") or "(registrar abuse contact not in WHOIS - check registrar site)"
    return f"""To: {to_line}
Subject: Phishing / brand impersonation takedown request - {r.get('candidate_domain','')}

Dear Abuse Team,

We request suspension of the domain below. It imitates the brand
{brand} and presents a phishing risk to customers.

Abusive domain: {r.get('candidate_domain','')}
Imitates: {brand} (edit distance {r.get('distance','')} - {r.get('trick','')})
Final risk: {r.get('final_risk','')}
DNS status: {r.get('dns_status','')}  Resolves to: {r.get('ip','') or 'not resolving'}
Registered: {r.get('created','') or 'unknown'} (age {r.get('age_years','') or 'unknown'} years)
Registrar: {r.get('registrar','') or 'unknown'}
Brand-owned: {r.get('brand_owned','')}
ML phishing probability (URL pattern): {pct_txt}
Lure words in name: {r.get('lure_words','') or 'none'}

Evidence was collected passively from public DNS and WHOIS records and
URL-text analysis. The suspect site was not visited.

Requested action: investigate and suspend the domain for phishing /
brand impersonation under your abuse policy.

Note: ML probability is a risk indicator, not proof. Please review the
evidence above before acting.

Regards,
PhishTrace brand-protection scan
Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}
"""

def blocklist_text(brand, rows):
    lines = [f"# PhishTrace blocklist - {brand}",
             f"# Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
             "# HIGH + MEDIUM look-alike domains. Hosts / Pi-hole format:",
             "# paste into /etc/hosts or Pi-hole blocklist. Review before deploying.",
             ""]
    picked = [r for r in rows if r.get("final_risk") in ("HIGH", "MEDIUM")]
    if not picked:
        lines.append("# No HIGH or MEDIUM domains in the latest scan.")
    for r in picked:
        pct = ml_percent(r.get("ml_prob"))
        lines.append(f"0.0.0.0 {r['candidate_domain']}  # {r['final_risk']} "
                     f"ML {pct if pct is not None else '-'}% {r.get('trick','')}")
    return "\n".join(lines) + "\n"

# ----------------------------------------------------------------------
# Presentable PDF report - minimal pure-Python PDF writer (stdlib only,
# no reportlab dependency). A4, coloured header, summary, charts as
# bars, candidate table, recommendations, page numbers.
def _pdf_escape(s):
    return (str(s).replace("\\", "\\\\").replace("(", "\\(")
            .replace(")", "\\)").replace("\n", " "))

def _wrap(text, width):
    words, lines, cur = str(text).split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + " " + w).strip()
    if cur:
        lines.append(cur)
    return lines or [""]

def make_pdf_report(brand, rows):
    """Presentable A4 PDF: KPI boxes, bordered/shaded tables, risk pills,
    structured action table. Pure stdlib; ops serialised below."""
    name = brand.split(".")[0]
    c = counts_of(rows)
    alive = sum(1 for r in rows if r.get("dns_status") == "ALIVE")
    new_names = load_new_names(name)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows_sorted = sorted(rows, key=lambda r: (RISK_ORDER.get(r["final_risk"], 9),
                                              r["candidate_domain"]))
    ML_MISSING = any(ml_percent(r.get("ml_prob")) is None for r in rows)

    EMERALD = (0.02, 0.35, 0.24)
    EMERALD2 = (0.02, 0.45, 0.30)
    INK = (0.08, 0.13, 0.10)
    GREY = (0.35, 0.45, 0.40)
    BORDER = (0.78, 0.84, 0.80)
    SHADE = (0.94, 0.97, 0.95)
    WHITE = (1, 1, 1)
    RISK_RGB = {"HIGH": (0.86, 0.15, 0.15), "MEDIUM": (0.92, 0.35, 0.05),
                "LOW": (0.45, 0.48, 0.52), "SAFE - brand-owned": (0.09, 0.64, 0.29),
                "WATCH": (0.15, 0.39, 0.92)}
    RISK_BG = {"HIGH": (0.99, 0.89, 0.89), "MEDIUM": (1.0, 0.93, 0.85),
               "LOW": (0.95, 0.96, 0.96), "SAFE - brand-owned": (0.86, 0.97, 0.89),
               "WATCH": (0.86, 0.92, 1.0)}
    X0, X1, W = 42, 553, 511

    pages, ops, y = [], [], [716]

    def header_band():
        ops.append(("rect", 0, 742, 595, 50, EMERALD))
        ops.append(("text", 42, 764, 17, True, WHITE,
                    "PhishTrace - Brand Protection Report"))
        ops.append(("text", 42, 750, 9, False, (0.82, 0.95, 0.88),
                    "Automated Footprinting & ML-Based Detection of "
                    "Look-Alike Phishing Domains"))
        y[0] = 716

    def new_page():
        nonlocal ops
        pages.append(ops)
        ops = []
        header_band()

    def ensure(height):
        if y[0] - height < 56:
            new_page()

    def text(x, yy, s, size=10, bold=False, color=INK):
        ops.append(("text", x, yy, size, bold, color, str(s)))

    def heading(s):
        ensure(30)
        text(X0, y[0], s, 12.5, True, EMERALD2)
        ops.append(("line", X0, y[0] - 5, X1, y[0] - 5, EMERALD2, 1.2))
        y[0] -= 24

    def para(s, size=9.5):
        for part in _wrap(s, 92):
            ensure(15)
            text(X0, y[0], part, size)
            y[0] -= 13.5
        y[0] -= 5

    def table_header(cols, labels):
        ensure(20)
        top = y[0]
        ops.append(("rect", X0, top - 18, W, 18, EMERALD))
        x = X0
        for wdt, lab in zip(cols, labels):
            text(x + 5, top - 13, lab, 8.5, True, WHITE)
            x += wdt
        ops.append(("box", X0, top - 18, W, 18, BORDER))
        y[0] = top - 18

    def table_row(cols, cells, height=16, shade=False, bold_first=False):
        """cells: list of (text, color, bold) or plain strings."""
        top = y[0]
        if shade:
            ops.append(("rect", X0, top - height, W, height, SHADE))
        x = X0
        for i, (wdt, cell) in enumerate(zip(cols, cells)):
            if isinstance(cell, tuple):
                s, color, bold = cell
            else:
                s, color, bold = cell, INK, (bold_first and i == 0)
            # Courier char width = 0.6 * size; clip to column
            maxchars = max(3, int((wdt - 9) / (0.6 * 8.5)))
            lines = _wrap(str(s), maxchars)[:2]
            for j, ln in enumerate(lines):
                text(x + 5, top - 12 - j * 10, ln[:maxchars], 8.5, bold, color)
            x += wdt
        ops.append(("box", X0, top - height, W, height, BORDER))
        x = X0
        for wdt in cols[:-1]:
            x += wdt
            ops.append(("line", x, top - height, x, top, BORDER, 0.6))
        y[0] = top - height

    header_band()
    text(X0, y[0], f"Brand scanned: {brand}", 15, True)
    y[0] -= 20
    text(X0, y[0], f"Generated: {now}    |    NEW since last run: {len(new_names)}",
         9.5, False, GREY)
    y[0] -= 26

    # KPI boxes row
    kpis = [("CANDIDATES", len(rows), EMERALD2), ("ALIVE", alive, EMERALD2),
            ("HIGH", c["HIGH"], RISK_RGB["HIGH"]),
            ("MEDIUM", c["MEDIUM"], RISK_RGB["MEDIUM"]),
            ("SAFE", c["SAFE - brand-owned"], RISK_RGB["SAFE - brand-owned"]),
            ("WATCH", c["WATCH"], RISK_RGB["WATCH"])]
    bw, gap, bh = 81, 5, 52
    top = y[0]
    for i, (lab, val, col) in enumerate(kpis):
        x = X0 + i * (bw + gap)
        ops.append(("rect", x, top - bh, bw, bh, WHITE))
        ops.append(("rect", x, top - 5, bw, 5, col))
        ops.append(("box", x, top - bh, bw, bh, BORDER))
        text(x + 8, top - 30, str(val), 19, True, col)
        text(x + 8, top - 44, lab, 7.5, True, GREY)
    y[0] = top - bh - 22

    heading("Executive summary")
    para(f"PhishTrace generated {len(rows)} one-letter look-alike candidates "
         f"around {brand} and verified each one passively using public DNS, "
         f"WHOIS registration data, brand-ownership checks, lure-word flags, "
         f"and an ML model that scores the URL text pattern of every "
         f"candidate. {alive} candidates currently resolve. "
         f"{c['HIGH']} are HIGH risk and {c['MEDIUM']} are MEDIUM risk; "
         f"these need human review and, where confirmed, registrar takedown. "
         f"{c['SAFE - brand-owned']} are brand-owned defensive registrations. "
         f"{c['WATCH']} do not resolve today and stay on the watchlist.")
    para("ML probability is a pattern-based risk indicator, not proof of "
         "phishing. No suspect website was visited during this scan."
         + (" Rows marked \u2014 in ML% come from an older saved scan; "
            "rescan to fill ML scores for every candidate." if ML_MISSING else ""))

    heading("Risk distribution")
    topn = max(c.values()) or 1
    for k in RISK_KEYS:
        ensure(20)
        text(X0, y[0], k.replace("SAFE - brand-owned", "SAFE"), 9, True)
        ops.append(("rect", 150, y[0] - 3, 330, 11, (0.92, 0.94, 0.92)))
        ops.append(("rect", 150, y[0] - 3,
                    max(2, int(330 * c[k] / topn)), 11, RISK_RGB[k]))
        text(490, y[0], str(c[k]), 10, True)
        pct = round(100 * c[k] / len(rows)) if rows else 0
        text(515, y[0], f"({pct}%)", 8.5, False, GREY)
        y[0] -= 19
    y[0] -= 10

    heading("Imitation trick types")
    tcols = [391, 120]
    table_header(tcols, ["Trick type", "Candidates"])
    for i, (trick, n) in enumerate(
            Counter(r.get("trick", "unknown") for r in rows).most_common(6)):
        ensure(18)
        table_row(tcols, [trick, str(n)], shade=(i % 2 == 1))
    y[0] -= 18

    ensure(90)
    heading("Candidate results")
    ccols = [172, 80, 92, 44, 44, 79]
    clabels = ["Candidate", "Risk", "DNS", "ML%", "Age", "Lure words"]
    table_header(ccols, clabels)
    for i, r in enumerate(rows_sorted):
        if y[0] - 16 < 56:
            new_page()
            heading("Candidate results (continued)")
            table_header(ccols, clabels)
        risk = r["final_risk"]
        pct = ml_percent(r.get("ml_prob"))
        lure = r.get("lure_words") or ", ".join(
            lure_words_for(r.get("candidate_domain", ""))) or "\u2014"
        cand = r["candidate_domain"] + ("  NEW" if r["candidate_domain"] in new_names else "")
        top = y[0]
        table_row(ccols, [
            cand,
            ("", INK, False),
            r.get("dns_status", ""),
            (str(pct) if pct is not None else "\u2014"),
            str(r.get("age_years") or "\u2014"),
            lure,
        ], shade=(i % 2 == 1))
        # risk pill drawn over its cell
        px = X0 + ccols[0] + 6
        label = risk.replace("SAFE - brand-owned", "SAFE")
        pw = min(ccols[1] - 12, 14 + len(label) * 5.6)
        ops.append(("rect", px, top - 14, pw, 12, RISK_BG[risk]))
        ops.append(("box", px, top - 14, pw, 12, RISK_RGB[risk]))
        text(px + 6, top - 10.5, label, 8, True, RISK_RGB[risk])
    y[0] -= 18

    actionable = [r for r in rows_sorted if r["final_risk"] in ("HIGH", "MEDIUM")]
    steps = [
        "Review each HIGH/MEDIUM domain in the action table and file the "
        "prepared takedown draft with the registrar abuse contact.",
        "Deploy the exported blocklist (hosts/Pi-hole format) so users on "
        "managed networks cannot reach confirmed phishing domains.",
        "Keep the brand on the watchlist and rescan regularly; NEW "
        "look-alikes are flagged automatically between runs.",
        "Warn customers through official channels if a live look-alike is "
        "used in SMS/email campaigns; analyse suspicious messages with the "
        "Email & SMS module.",
    ]
    # numbered steps in shaded box
    step_lines = []
    for i, s in enumerate(steps, 1):
        wrapped = _wrap(s, 86)
        step_lines.append(f"{i}. {wrapped[0]}")
        step_lines += [f"   {w}" for w in wrapped[1:]]
    box_h = len(step_lines) * 13 + 14
    ensure(box_h + 60)
    heading("Recommended actions")
    top = y[0]
    ops.append(("rect", X0, top - box_h, W, box_h, SHADE))
    ops.append(("box", X0, top - box_h, W, box_h, EMERALD2))
    yy = top - 16
    for ln in step_lines:
        text(X0 + 10, yy, ln, 9)
        yy -= 13
    y[0] = top - box_h - 18

    if actionable:
        shown = actionable[:10]
        acols = [62, 148, 177, 124]
        alabels = ["Priority", "Domain", "Registrar / abuse contact", "Action"]
        table_header(acols, alabels)
        for i, r in enumerate(shown):
            if y[0] - 30 < 56:
                new_page()
                heading("Recommended actions (continued)")
                table_header(acols, alabels)
            registrar = r.get("registrar") or "unknown registrar"
            abuse = r.get("abuse_email") or "see registrar site"
            action = ("File takedown now" if r["final_risk"] == "HIGH"
                      else "Review + takedown draft")
            top = y[0]
            table_row(acols, [
                ("", INK, False),
                r["candidate_domain"],
                f"{registrar} / {abuse}",
                action,
            ], height=30, shade=(i % 2 == 1))
            px = X0 + 6
            label = r["final_risk"]
            pw = min(acols[0] - 12, 14 + len(label) * 5.6)
            ops.append(("rect", px, top - 20, pw, 13, RISK_BG[label]))
            ops.append(("box", px, top - 20, pw, 13, RISK_RGB[label]))
            text(px + 6, top - 16, label, 8, True, RISK_RGB[label])
        if len(actionable) > len(shown):
            y[0] -= 16
            ensure(16)
            text(X0, y[0], f"+{len(actionable) - len(shown)} more HIGH/MEDIUM "
                           f"domains in the blocklist below and CSV export.",
                 9, True, EMERALD2)
            y[0] -= 14
    else:
        para("No HIGH or MEDIUM domains need takedown action from this scan.")
    y[0] -= 8

    # Blocklist appendix: every actionable domain, deployable as-is.
    ensure(90)
    heading("Blocklist (deployable)")
    para("All HIGH and MEDIUM look-alike domains from this scan, in hosts / "
         "Pi-hole format. Paste the hosts entries into /etc/hosts or a "
         "Pi-hole blocklist so users on managed networks cannot reach "
         "these domains. Review before deploying - ML risk is an "
         "indicator, not proof.")
    if actionable:
        bcols = [170, 80, 261]
        blabels = ["Domain", "Risk", "Hosts entry"]
        table_header(bcols, blabels)
        for i, r in enumerate(actionable):
            if y[0] - 16 < 56:
                new_page()
                heading("Blocklist (continued)")
                table_header(bcols, blabels)
            top = y[0]
            table_row(bcols, [
                r["candidate_domain"],
                ("", INK, False),
                f"0.0.0.0 {r['candidate_domain']}",
            ], shade=(i % 2 == 1))
            px = X0 + bcols[0] + 6
            label = r["final_risk"]
            pw = min(bcols[1] - 12, 14 + len(label) * 5.6)
            ops.append(("rect", px, top - 14, pw, 12, RISK_BG[label]))
            ops.append(("box", px, top - 14, pw, 12, RISK_RGB[label]))
            text(px + 6, top - 10.5, label, 8, True, RISK_RGB[label])
    else:
        para("No HIGH/MEDIUM domains to block from this scan.")
    y[0] -= 16
    para("Method note: passive only - public DNS + WHOIS + URL-text ML "
         "scoring. Suspect sites were not visited. A human reviews evidence "
         "before any complaint is filed.")
    pages.append(ops)

    # Serialise pages into a minimal valid PDF 1.4 file.
    objects = []

    def add_obj(data):
        objects.append(data if isinstance(data, bytes)
                       else data.encode("cp1252", "replace"))
        return len(objects)

    font_reg = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Courier "
                       "/Encoding /WinAnsiEncoding >>")
    font_bold = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold "
                        "/Encoding /WinAnsiEncoding >>")
    page_ids, content_ids = [], []
    for pi, page_ops in enumerate(pages):
        stream = []
        for op in page_ops:
            if op[0] == "rect":
                _, x, yy, w, h, (r, g, b) = op
                stream.append(f"{r:.3f} {g:.3f} {b:.3f} rg "
                              f"{x:.1f} {yy:.1f} {w:.1f} {h:.1f} re f")
            elif op[0] == "box":
                _, x, yy, w, h, (r, g, b) = op
                stream.append(f"{r:.3f} {g:.3f} {b:.3f} RG 0.7 w "
                              f"{x:.1f} {yy:.1f} {w:.1f} {h:.1f} re S")
            elif op[0] == "line":
                _, x1, y1, x2, y2, (r, g, b), wd = op
                stream.append(f"{r:.3f} {g:.3f} {b:.3f} RG {wd} w "
                              f"{x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S")
            else:
                _, x, yy, size, bold, (r, g, b), txt = op
                font = "F2" if bold else "F1"
                stream.append(f"BT /{font} {size} Tf {r:.3f} {g:.3f} {b:.3f} rg "
                              f"{x:.1f} {yy:.1f} Td ({_pdf_escape(txt)}) Tj ET")
        stream.append(f"BT /F1 8 Tf 0.45 0.52 0.48 rg 42 36 Td "
                      f"(PhishTrace report - {_pdf_escape(brand)} - page "
                      f"{pi + 1} of {len(pages)}) Tj ET")
        stream.append(f"0.02 0.45 0.30 RG 0.8 w 42 48 m 553 48 l S")
        data = "\n".join(stream).encode("cp1252", "replace")
        cid = add_obj(b"<< /Length " + str(len(data)).encode() + b" >>\nstream\n"
                      + data + b"\nendstream")
        content_ids.append(cid)
    pages_id_placeholder = len(objects) + len(pages) + 1
    for cid in content_ids:
        pid = add_obj(f"<< /Type /Page /Parent {pages_id_placeholder} 0 R "
                      f"/MediaBox [0 0 595 842] /Contents {cid} 0 R "
                      f"/Resources << /Font << /F1 {font_reg} 0 R "
                      f"/F2 {font_bold} 0 R >> >> >>")
        page_ids.append(pid)
    kids = " ".join(f"{p} 0 R" for p in page_ids)
    pages_id = add_obj(f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>")
    catalog_id = add_obj(f"<< /Type /Catalog /Pages {pages_id} 0 R >>")

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for i, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets[1:]:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
            f"startxref\n{xref}\n%%EOF\n").encode()
    return bytes(out)

# ----------------------------------------------------------------------
def run_scan(brand):
    name, _, suffix = brand.partition(".")
    st = RUNS[brand]
    try:
        model, features_order, err = get_model()
        if model is None:
            st["log"].append(f"ML model could not be loaded: {err}")
            st["log"].append("Start the app from ~/phishtrace with the venv active.")
            return
        variants = pt.generate_variants(name)
        candidates = [(f"{v}.{suffix}", trick, pt.edit_distance(name, v))
                      for v, trick in sorted(variants.items())]
        for alt in ["com", "in", "co", "net", "org"]:
            if alt != suffix:
                candidates.append((f"{name}.{alt}", "same name, different ending", 0))
        st["total"] = len(candidates)
        import socket as _s
        _s.setdefaulttimeout(3)
        rows = []
        for candidate, trick, dist in candidates:
            st["log"].append(f"Checking {candidate} ...")
            # ML score for EVERY candidate (v7 fix): the model reads the
            # name pattern only, so a non-resolving name still gets a
            # probability. Previously only ALIVE names were scored and
            # the ML column showed blank for the rest.
            prob = None
            try:
                prob = pt.ml_score(model, features_order,
                                   f"https://{candidate}", name)
            except Exception:
                prob = None
            lure = ", ".join(lure_words_for(candidate))
            try:
                ip = pt.check_dns(candidate)
                status = "ALIVE" if ip else "not resolving"
                info = {"created": None, "age_years": None, "registrar": None,
                        "brand_owned": False, "abuse_email": None}
                if ip:
                    info = pt.read_whois(candidate, name, brand)
                    time.sleep(1)
                risk = pt.final_risk(status, info, dist, prob)
                rows.append({
                    "candidate_domain": candidate, "trick": trick, "distance": dist,
                    "dns_status": status, "ip": ip or "",
                    "created": info["created"] or "",
                    "age_years": info["age_years"] if info["age_years"] is not None else "",
                    "registrar": info["registrar"] or "",
                    "brand_owned": "yes" if info["brand_owned"] else "no",
                    "abuse_email": info["abuse_email"] or "",
                    "ml_prob": round(prob, 2) if prob is not None else "",
                    "lure_words": lure,
                    "final_risk": risk,
                })
                st["log"].append(f"{candidate} -> {risk} "
                                 f"(ML {ml_percent(prob)}%)")
            except Exception as e:
                st["log"].append(f"{candidate} -> error ({e}); marked WATCH")
                rows.append({
                    "candidate_domain": candidate, "trick": trick, "distance": dist,
                    "dns_status": "error", "ip": "", "created": "", "age_years": "",
                    "registrar": "", "brand_owned": "no", "abuse_email": "",
                    "ml_prob": round(prob, 2) if prob is not None else "",
                    "lure_words": lure, "final_risk": "WATCH",
                })
            st["done"] += 1
        out_csv = os.path.join(BASE, f"results_final_{name}.csv")
        prev_alive = set()
        if os.path.exists(out_csv):
            with open(out_csv, newline="") as f:
                for r in csv.DictReader(f):
                    if r.get("dns_status") == "ALIVE":
                        prev_alive.add(r["candidate_domain"])
        alive_now = {r["candidate_domain"] for r in rows if r["dns_status"] == "ALIVE"}
        new_alive = sorted(alive_now - prev_alive) if prev_alive else []
        fieldnames = ["candidate_domain", "trick", "distance", "dns_status",
                      "ip", "created", "age_years", "registrar", "brand_owned",
                      "abuse_email", "ml_prob", "lure_words", "final_risk"]
        with open(out_csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fieldnames)
            w.writeheader()
            w.writerows(rows)
        with open(os.path.join(BASE, f"new_{name}.txt"), "w") as f:
            f.write("\n".join(new_alive))
        # Text report via engine (kept for compatibility). Engine rows
        # may not know lure_words; extra keys are ignored by its writer.
        try:
            pt.write_report(brand, rows, new_alive,
                            os.path.join(BASE, f"report_{name}.txt"))
        except Exception as e:
            st["log"].append(f"Text report warning: {e}")
        if new_alive:
            st["log"].append(f"NEW since last run: {', '.join(new_alive)}")
        st["log"].append("Scan complete. PDF report, blocklist and takedown "
                         "drafts are on the results page.")
    except Exception as e:
        st["log"].append(f"Scan stopped early: {e}")
    finally:
        st["running"] = False

def api_check(domain):
    domain = (domain or "").strip().lower()
    if not domain:
        return 400, {"error": "pass ?domain=example.com"}
    url = domain if "://" in domain else "https://" + domain
    host, words, obs = link_observations(url)
    model, features_order, err = get_model()
    if model is None:
        return 503, {"domain": host, "error": f"ML model unavailable: {err}"}
    prob = pt.ml_score(model, features_order, url, "")
    verdict, _ = verdict_for_prob(prob)
    return 200, {
        "domain": host,
        "ml_probability": round(prob, 4),
        "ml_percent": round(prob * 100),
        "verdict": verdict,
        "lure_words": words,
        "observations": obs,
        "note": "ML probability from URL text pattern only; the site was "
                "not visited. Probability is not proof of phishing.",
    }

# ----------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    def _send(self, body, status=200, ctype="text/html; charset=utf-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, payload, status=200):
        self._send(json.dumps(payload, indent=2), status=status,
                   ctype="application/json")

    def _redirect(self, location):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _attachment(self, data, filename, ctype="application/octet-stream"):
        if isinstance(data, str):
            data = data.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Disposition",
                         f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _download(self, name, kind):
        safe = re.sub(r"[^a-z0-9]", "", (name or "").lower())
        if not safe:
            self._send(layout("Not found", "<div class='panel empty-state'><h2>File not found</h2></div>", polished=True), status=404)
            return
        brand = safe + ".com"
        if kind == "pdf":
            rows = load_rows(safe)
            if not rows:
                self._send(layout("Not found", "<h2>No saved scan for this brand</h2>"),
                           status=404)
                return
            self._attachment(make_pdf_report(brand, rows),
                             f"phishtrace-report-{safe}.pdf",
                             ctype="application/pdf")
            return
        if kind == "blocklist":
            rows = load_rows(safe)
            if not rows:
                self._send(layout("Not found", "<h2>No saved scan for this brand</h2>"),
                           status=404)
                return
            self._attachment(blocklist_text(brand, rows),
                             f"blocklist-{safe}.txt", ctype="text/plain")
            return
        filename = (f"results_final_{safe}.csv" if kind == "csv"
                    else f"report_{safe}.txt")
        path = os.path.join(BASE, filename)
        if not os.path.exists(path):
            self._send(layout("Not found", "<div class='panel empty-state'><h2>File not found</h2></div>", polished=True), status=404)
            return
        with open(path, "rb") as f:
            data = f.read()
        self._attachment(data, filename)

    def _start_scan(self, brand):
        if brand in RUNS and RUNS[brand]["running"]:
            self._redirect(f"/progress?brand={brand}")
            return
        RUNS[brand] = {"running": True, "done": 0, "total": 0, "log": []}
        threading.Thread(target=run_scan, args=(brand,), daemon=True).start()
        self._redirect(f"/progress?brand={brand}")

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        brand = (q.get("brand", [""])[0]).strip().lower()
        if u.path == "/":
            self._send(page_home())
        elif u.path == "/run":
            if brand and "." in brand:
                self._start_scan(brand)
            else:
                self._send(page_run())
        elif u.path == "/check":
            self._send(page_check((q.get("url", [""])[0]).strip()))
        elif u.path == "/message":
            sample = (q.get("sample", [""])[0]).strip().lower()
            if sample == "phish":
                self._send(page_message(SAMPLE_PHISH, "ICICI Bank <alerts@icici-verify.xyz>", analyse=False))
            elif sample == "genuine":
                self._send(page_message(SAMPLE_GENUINE, "ICICI Bank <alerts@icicibank.com>", analyse=False))
            elif sample == "email-phish":
                self._send(page_message(SAMPLE_EMAIL_PHISH, "ICICI Bank Security <security@icicibank-secure-verify.xyz>", analyse=False))
            elif sample == "email-genuine":
                self._send(page_message(SAMPLE_EMAIL_GENUINE, "ICICI Bank <alerts@icicibank.com>", analyse=False))
            else:
                self._send(page_message())
        elif u.path == "/feeds":
            self._send(page_feeds(brand,
                                  refresh=q.get("refresh", [""])[0] == "1"))
        elif u.path == "/watchlist":
            self._send(page_watchlist())
        elif u.path == "/api/check":
            domain = (q.get("domain", [""])[0] or q.get("url", [""])[0]).strip()
            status, payload = api_check(domain)
            self._send_json(payload, status=status)
        elif u.path == "/takedown":
            name = re.sub(r"[^a-z0-9]", "", brand.split(".")[0].lower())
            domain = (q.get("domain", [""])[0]).strip().lower()
            rows = load_rows(name)
            row = next((r for r in rows
                        if r["candidate_domain"].lower() == domain), None)
            if row is None:
                self._send(layout("Not found",
                                  "<div class='panel empty-state'><h2>Domain not in saved scan</h2></div>", polished=True), status=404)
            else:
                self._attachment(takedown_text(name + ".com", row),
                                 f"takedown-{domain}.txt", ctype="text/plain")
        elif u.path == "/download":
            self._download(brand, (q.get("kind", ["report"])[0]).strip().lower())
        elif u.path == "/status":
            st = RUNS.get(brand) or {"running": False, "done": 0, "total": 0, "log": []}
            self._send_json({"running": st["running"], "done": st["done"],
                             "total": st["total"], "log": st["log"]})
        elif u.path == "/progress":
            self._send(page_progress(brand))
        elif u.path == "/results":
            self._send(page_results(brand if "." in brand else brand + ".com"))
        elif u.path == "/report":
            self._send(page_report(brand))
        else:
            self._send(layout("Not found", "<div class='panel empty-state'><h2>Page not found</h2></div>", polished=True), status=404)

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        data = parse_qs(raw)
        if path == "/run":
            brand = (data.get("brand", [""])[0]).strip().lower()
            if not brand or "." not in brand:
                self._send(page_run("Please type a full domain, e.g. icicibank.com"))
                return
            self._start_scan(brand)
        elif path == "/message":
            text = (data.get("text", [""])[0]).strip()
            sender = (data.get("sender", [""])[0]).strip()
            self._send(page_message(text, sender))
        elif path == "/check":
            self._send(page_check((data.get("url", [""])[0]).strip()))
        else:
            self._send(layout("Not found", "<div class='panel empty-state'><h2>Page not found</h2></div>", polished=True), status=404)

    def log_message(self, *args):
        pass

if __name__ == "__main__":
    print(f"PhishTrace v7 web app running at http://localhost:{PORT}")
    print("Open that address in Firefox. Stop the server with Ctrl+C.")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
