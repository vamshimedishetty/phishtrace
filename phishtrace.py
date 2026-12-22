# PhishTrace - Package 3: the integrated tool.
# Chains every layer built so far into one run:
#   FIND    generate the closest look-alike names of a brand (Package 2)
#   VERIFY  DNS existence + WHOIS age/owner (Package 2), plus the ML
#           model's pattern score for each name (Package 1)
#   REPORT  one final risk per candidate, a written report, and a
#           takedown evidence pack for the HIGH-risk names
#   WATCH   if a previous run exists, names that are NEW since then
#           are flagged - that is the monitoring mode.
# Passive only: public DNS + WHOIS lookups. No candidate site is visited.
#
# Run inside the project venv (the ML model needs it):
#   source venv/bin/activate
#   python3 phishtrace.py icicibank.com

import socket
import shutil
import subprocess
import sys
import csv
import os
import re
import time
from pathlib import Path
from contextlib import closing
import sqlite3
from datetime import datetime, timezone
from urllib.parse import urlparse

# ======================================================================
# FIND - closest-match generation + edit distance (from Package 2)
# ======================================================================
def edit_distance(a, b):
    m = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        m[i][0] = i
    for j in range(len(b) + 1):
        m[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            m[i][j] = min(m[i - 1][j] + 1, m[i][j - 1] + 1, m[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                m[i][j] = min(m[i][j], m[i - 2][j - 2] + 1)
    return m[-1][-1]

LOOK_ALIKES = {"i": "1", "l": "1", "o": "0", "e": "3", "s": "5"}

def generate_variants(name):
    out = {}
    for i in range(len(name)):
        out[name[:i] + name[i + 1:]] = "one letter missing"
        out[name[:i] + name[i] + name[i:]] = "one letter doubled"
    for i in range(len(name) - 1):
        out[name[:i] + name[i + 1] + name[i] + name[i + 2:]] = "neighbouring letters swapped"
    for i, ch in enumerate(name):
        if ch in LOOK_ALIKES:
            out[name[:i] + LOOK_ALIKES[ch] + name[i + 1:]] = "look-alike letter swap"
    if "rn" in name:
        out[name.replace("rn", "m")] = "look-alike letter swap (rn->m)"
    if "m" in name and "rn" not in name:
        out[name.replace("m", "rn", 1)] = "look-alike letter swap (m->rn)"
    out.pop(name, None)
    return out

# ======================================================================
# VERIFY part 1 - DNS + WHOIS (from Package 2, WHOIS now retries once
# and also captures the registrar's abuse email for the takedown pack)
# ======================================================================
def check_dns(domain):
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return None

def parse_whois_text(text, name, brand):
    info = {"created": None, "age_years": None, "registrar": None,
            "brand_owned": False, "abuse_email": None}
    m = re.search(r"Creation Date:\s*(\d{4})-(\d{2})-(\d{2})", text)
    if m:
        created = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                           tzinfo=timezone.utc)
        info["created"] = created.strftime("%Y-%m-%d")
        info["age_years"] = round((datetime.now(timezone.utc) - created).days / 365.25, 1)
    m = re.search(r"Registrar:\s*(.+)", text)
    if m:
        info["registrar"] = m.group(1).strip()
    m = re.search(r"Registrar Abuse Contact Email:\s*(\S+)", text)
    if m:
        info["abuse_email"] = m.group(1).strip()
    info["brand_owned"] = brand_owned_check(text, name, brand)
    return info

def brand_owned_check(text, name, brand):
    if re.search(r"[\w.+-]+@" + re.escape(brand) + r"\b", text, re.I):
        return True
    squash = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())
    for m in re.finditer(r"(Registrant|Admin|Tech)[^\n]*?(Organization|Organisation|Name):\s*(.+)", text):
        if squash(name) in squash(m.group(3)):
            return True
    return False

def read_whois(domain, name, brand):
    """WHOIS servers sometimes drop a query (throttling). If the first
    read brings back nothing at all, wait and try once more before
    honestly reporting 'unknown'."""
    empty = {"created": None, "age_years": None, "registrar": None,
             "brand_owned": False, "abuse_email": None}
    if not shutil.which("whois") or domain.startswith("-"):
        return empty
    for attempt in range(2):
        try:
            result = subprocess.run(["whois", domain], capture_output=True,
                                    text=True, timeout=25)
            info = parse_whois_text(result.stdout or "", name, brand)
        except Exception:
            info = empty
        if info["created"] is not None or info["registrar"] is not None:
            return info
        if attempt == 0:
            time.sleep(2)
    return info

# ======================================================================
# VERIFY part 2 - the ML model (Package 1). The model was trained on 26
# measurements taken from a URL's text. This extractor measures a
# candidate's name the same way, from the name alone - no site visit.
# Two honest notes: (1) a bare domain has no path/query, so those
# measures are 0 - the model is judging the NAME's pattern only;
# (2) a few dataset measures (RandomString, EmbeddedBrandName) are
# heuristics in the original data too, matched here as closely as the
# name alone allows.
# ======================================================================
SENSITIVE_WORDS = ["secure", "account", "webscr", "login", "ebayisapi",
                   "signing", "banking", "confirm"]

def extract_features(url, brand_name):
    p = urlparse(url)
    host = p.hostname or ""
    path = p.path or ""
    query = p.query or ""
    labels = host.split(".") if host else []
    subdomain = ".".join(labels[:-2]) if len(labels) > 2 else ""
    domain_token = labels[-2] if len(labels) >= 2 else host

    def looks_random(token):
        return (len(token) >= 10 and any(c.isdigit() for c in token)
                and any(c.isalpha() for c in token))

    tokens = re.split(r"[.\-/]", host + path)
    return {
        "NumDots": url.count("."),
        "SubdomainLevel": max(len(labels) - 2, 0),
        "PathLevel": len([s for s in path.split("/") if s]),
        "UrlLength": len(url),
        "NumDash": url.count("-"),
        "NumDashInHostname": host.count("-"),
        "AtSymbol": 1 if "@" in url else 0,
        "TildeSymbol": 1 if "~" in url else 0,
        "NumUnderscore": url.count("_"),
        "NumPercent": url.count("%"),
        "NumQueryComponents": (query.count("&") + 1) if query else 0,
        "NumAmpersand": url.count("&"),
        "NumHash": url.count("#"),
        "NumNumericChars": sum(c.isdigit() for c in url),
        "NoHttps": 0 if p.scheme == "https" else 1,
        "RandomString": 1 if any(looks_random(t) for t in tokens) else 0,
        "IpAddress": 1 if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host) else 0,
        "DomainInSubdomains": 1 if domain_token and domain_token in subdomain else 0,
        "DomainInPaths": 1 if domain_token and domain_token in path else 0,
        "HttpsInHostname": 1 if "https" in host else 0,
        "HostnameLength": len(host),
        "PathLength": len(path),
        "QueryLength": len(query),
        "DoubleSlashInPath": 1 if "//" in path else 0,
        "NumSensitiveWords": sum(url.lower().count(w) for w in SENSITIVE_WORDS),
        "EmbeddedBrandName": 1 if brand_name and (brand_name in subdomain or brand_name in path) else 0,
    }

def model_path(base=None, state=None):
    """Resolve the same local model in CLI scans and web requests."""
    base = Path(base or Path(__file__).resolve().parent)
    state = Path(state or os.environ.get('PHISHTRACE_STATE', base / 'state'))
    database = state / 'protection.sqlite3'
    if database.is_file():
        with closing(sqlite3.connect(database, timeout=8)) as db:
            row = db.execute("SELECT v FROM meta WHERE k='ml_version'").fetchone()
        if row and re.fullmatch('[0-9a-f]{32}', row[0]):
            return state / ('reviewed-' + row[0] + '.pkl')
    return base / 'phishtrace_model.pkl'


def load_model(filename=None):
    """Load the locally trained model from this installation, never from a request."""
    import joblib
    bundle = joblib.load(filename or model_path())
    return bundle["model"], bundle["features"]

def ml_score(model, features_order, url, brand_name):
    """Phishing probability (0 to 1) the model assigns to this name."""
    feats = extract_features(url, brand_name)
    row = [[feats[f] for f in features_order]]
    if hasattr(model, "feature_names_in_"):
        # Match the training schema and let sklearn detect incompatible column orders.
        import pandas as pd
        row = pd.DataFrame(row, columns=features_order)
    return float(model.predict_proba(row)[0][1])

# ======================================================================
# FINAL RISK - every layer votes; the strongest signal wins.
#   brand-owned                       -> SAFE (the brand's own shield)
#   not resolving                     -> WATCH (cannot phish today)
#   alive + under 1 year old          -> HIGH (newborn look-alike)
#   alive + ML >= 0.70                -> HIGH (name pattern screams phish)
#   alive + distance 1 + ML >= 0.50   -> HIGH
#   alive + age <= 5 yrs or unknown,
#     or ML >= 0.40                   -> MEDIUM (a human should look)
#   otherwise                         -> LOW (old, parked profile)
# ======================================================================
def final_risk(status, info, dist, ml_prob):
    if status != "ALIVE":
        return "WATCH"
    if info["brand_owned"]:
        return "SAFE - brand-owned"
    age = info["age_years"]
    if age is not None and age < 1:
        return "HIGH"
    if ml_prob is not None and ml_prob >= 0.70:
        return "HIGH"
    if dist <= 1 and ml_prob is not None and ml_prob >= 0.50:
        return "HIGH"
    if age is None or age <= 5:
        return "MEDIUM"
    if ml_prob is not None and ml_prob >= 0.40:
        return "MEDIUM"
    return "LOW"

# ======================================================================
# REPORT - a written summary + takedown evidence pack for HIGH names.
# A takedown complaint to a registrar needs: the abusive domain, the
# brand it imitates, when it was registered, who the registrar is and
# their abuse contact, and the evidence (distance, DNS, ML score).
# ======================================================================
def write_report(brand, rows, new_alive, path):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = {}
    for r in rows:
        counts[r["final_risk"]] = counts.get(r["final_risk"], 0) + 1
    lines = []
    lines.append(f"PhishTrace report - {brand}")
    lines.append(f"Generated: {now}")
    lines.append(f"Candidates checked: {len(rows)}")
    for k in ["HIGH", "MEDIUM", "LOW", "SAFE - brand-owned", "WATCH"]:
        if k in counts:
            lines.append(f"  {k}: {counts[k]}")
    lines.append("")
    lines.append("ALL CANDIDATES")
    for r in rows:
        lines.append(
            f"- {r['candidate_domain']} | {r['trick']} | distance {r['distance']} | "
            f"{r['dns_status']} {r['ip']} | created {r['created']} age {r['age_years']} | "
            f"registrar {r['registrar']} | brand-owned {r['brand_owned']} | "
            f"ML pattern score {r['ml_prob']} | FINAL: {r['final_risk']}")
    if new_alive:
        lines.append("")
        lines.append("NEW SINCE LAST RUN (watch mode)")
        for d in new_alive:
            lines.append(f"- {d}")
    high = [r for r in rows if r["final_risk"] == "HIGH"]
    lines.append("")
    lines.append("TAKEDOWN EVIDENCE PACK")
    if not high:
        lines.append("No HIGH-risk domains in this run - nothing to file.")
    for r in high:
        lines.append("")
        lines.append(f"Reported domain: {r['candidate_domain']}")
        lines.append(f"Imitates: {brand} (edit distance {r['distance']} - {r['trick']})")
        lines.append(f"Registered: {r['created']} (age {r['age_years']} years)")
        lines.append(f"Registrar: {r['registrar']}")
        lines.append(f"Registrar abuse contact: {r['abuse_email']}")
        lines.append(f"Resolves to: {r['ip']}")
        lines.append(f"ML pattern score: {r['ml_prob']}")
        lines.append("Review the evidence and request investigation only if justified.")
    lines.append("")
    lines.append("Note: PhishTrace reports risk with evidence. It does not declare")
    lines.append("any domain guilty - a human reviews before any complaint is filed.")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")

# ======================================================================
# MAIN
# ======================================================================
def main():
    brand = sys.argv[1] if len(sys.argv) > 1 else "icicibank.com"
    name, _, suffix = brand.partition(".")

    try:
        model, features_order = load_model()
        print("ML model loaded (Package 1).")
    except Exception as e:
        print(f"Could not load phishtrace_model.pkl ({e}).")
        print("Activate the project environment and run python3 train_model.py if the model is missing.")
        return

    variants = generate_variants(name)
    candidates = [(f"{v}.{suffix}", trick, edit_distance(name, v))
                  for v, trick in sorted(variants.items())]
    for alt in ["com", "in", "co", "net", "org"]:
        if alt != suffix:
            candidates.append((f"{name}.{alt}", "same name, different ending", 0))

    print(f"Brand: {brand}  |  candidates: {len(candidates)}")
    print("Find -> Verify (DNS + WHOIS + ML) -> Report. A few minutes.\n")
    socket.setdefaulttimeout(3)

    rows = []
    for candidate, trick, dist in candidates:
        ip = check_dns(candidate)
        status = "ALIVE" if ip else "not resolving"
        info = {"created": None, "age_years": None, "registrar": None,
                "brand_owned": False, "abuse_email": None}
        prob = None
        if ip:
            info = read_whois(candidate, name, brand)
            time.sleep(1)
            prob = ml_score(model, features_order, f"https://{candidate}", name)
        risk = final_risk(status, info, dist, prob)
        rows.append({
            "candidate_domain": candidate, "trick": trick, "distance": dist,
            "dns_status": status, "ip": ip or "", "created": info["created"] or "",
            "age_years": info["age_years"] if info["age_years"] is not None else "",
            "registrar": info["registrar"] or "",
            "brand_owned": "yes" if info["brand_owned"] else "no",
            "abuse_email": info["abuse_email"] or "",
            "ml_prob": round(prob, 2) if prob is not None else "",
            "final_risk": risk,
        })
        if ip:
            print(f"{candidate:26s} ALIVE  ML {rows[-1]['ml_prob']}  "
                  f"age {rows[-1]['age_years']}  brand-owned {rows[-1]['brand_owned']}  => {risk}")
        else:
            print(f"{candidate:26s} not resolving  => {risk}")

    # WATCH: compare against the previous run's saved results, if any.
    out_csv = f"results_final_{name}.csv"
    prev_alive = set()
    if os.path.exists(out_csv):
        with open(out_csv) as f:
            for r in csv.DictReader(f):
                if r["dns_status"] == "ALIVE":
                    prev_alive.add(r["candidate_domain"])
    alive_now = {r["candidate_domain"] for r in rows if r["dns_status"] == "ALIVE"}
    new_alive = sorted(alive_now - prev_alive) if prev_alive else []

    with open(out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    report_path = f"report_{name}.txt"
    write_report(brand, rows, new_alive, report_path)

    print(f"\nDone. {len(alive_now)} of {len(rows)} candidates are ALIVE.")
    if prev_alive:
        print(f"NEW since last run: {len(new_alive)} {new_alive if new_alive else ''}")
    else:
        print("First run - baseline saved for watch mode.")
    print(f"Results: {out_csv}  |  Report: {report_path}")

if __name__ == "__main__":
    main()
