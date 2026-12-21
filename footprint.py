# PhishTrace - Package 2: the footprinting engine (part 2, WHOIS added).
# Given one real brand domain, this script:
#   1. generates the closest look-alike names (one small change away),
#   2. asks public DNS whether each name actually exists,
#   3. for every ALIVE name, reads its WHOIS record (age, registrar,
#      and whether the brand itself owns it),
#   4. gives each candidate a preliminary risk level,
#   5. prints and saves the results.
# It never connects to any candidate site - only public DNS and WHOIS
# lookups, which is what footprinting means.

import socket
import subprocess
import sys
import csv
import re
import time
from datetime import datetime, timezone

# ---------- edit distance ----------
# The minimum number of single-letter changes needed to turn A into B.
# One neighbouring-letter swap also counts as ONE change, because that is
# how a human makes the mistake when typing fast.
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

# ---------- the five closest-match tricks ----------
LOOK_ALIKES = {"i": "1", "l": "1", "o": "0", "e": "3", "s": "5"}

def generate_variants(name):
    """Returns {variant_name: trick_used}. All are one change from `name`."""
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

# ---------- DNS existence check ----------
def check_dns(domain):
    """IP address if the name resolves, else None. Asks the public DNS
    phonebook only - never visits the site."""
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return None

# ---------- WHOIS reading ----------
def parse_whois_text(text, name, brand):
    """Pulls the facts we use out of a WHOIS record's text:
    creation date (+ age in years), registrar, and whether the record
    shows the brand itself as the owner (brand name AND the brand's real
    domain both appearing, e.g. in the registrant email)."""
    info = {"created": None, "age_years": None, "registrar": None,
            "brand_owned": False}
    m = re.search(r"Creation Date:\s*(\d{4})-(\d{2})-(\d{2})", text)
    if m:
        created = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                           tzinfo=timezone.utc)
        info["created"] = created.strftime("%Y-%m-%d")
        info["age_years"] = round((datetime.now(timezone.utc) - created).days / 365.25, 1)
    m = re.search(r"Registrar:\s*(.+)", text)
    if m:
        info["registrar"] = m.group(1).strip()
    info["brand_owned"] = brand_owned_check(text, name, brand)
    return info

def brand_owned_check(text, name, brand):
    """True only on real ownership evidence:
    (a) an email address on the brand's own real domain in the record, or
    (b) the brand root inside a Registrant/Admin/Tech name-or-organisation
    line. A bare mention anywhere else does NOT count - the candidate's
    own name can hide the brand string inside it (iicicibank.com contains
    'icicibank.com'), which fooled the first version of this check."""
    if re.search(r"[\w.+-]+@" + re.escape(brand) + r"\b", text, re.I):
        return True
    squash = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())
    for m in re.finditer(r"(Registrant|Admin|Tech)[^\n]*?(Organization|Organisation|Name):\s*(.+)", text):
        if squash(name) in squash(m.group(3)):
            return True
    return False

def read_whois(domain, name, brand):
    """Runs the system `whois` tool for one domain and parses its output."""
    try:
        result = subprocess.run(["whois", domain], capture_output=True,
                                text=True, timeout=25)
        return parse_whois_text(result.stdout or "", name, brand)
    except Exception:
        return {"created": None, "age_years": None, "registrar": None,
                "brand_owned": False}

# ---------- preliminary risk ----------
# Rules (Package 3 will refine these with the ML model):
#   owner is the brand itself      -> SAFE (defensive registration)
#   alive and younger than 1 year  -> HIGH
#   alive, 1-5 years, or unknown   -> MEDIUM (a human should look)
#   alive and older than 5 years   -> LOW (likely parked / long-held)
#   not resolving                  -> WATCH (cannot phish today; monitor)
def preliminary_risk(status, info):
    if status != "ALIVE":
        return "WATCH"
    if info["brand_owned"]:
        return "SAFE - brand-owned"
    if info["age_years"] is None:
        return "MEDIUM"
    if info["age_years"] < 1:
        return "HIGH"
    if info["age_years"] <= 5:
        return "MEDIUM"
    return "LOW"

# ---------- main ----------
def main():
    brand = sys.argv[1] if len(sys.argv) > 1 else "icicibank.com"
    name, _, suffix = brand.partition(".")
    variants = generate_variants(name)

    candidates = [(f"{v}.{suffix}", trick, edit_distance(name, v))
                  for v, trick in sorted(variants.items())]
    for alt in ["com", "in", "co", "net", "org"]:
        if alt != suffix:
            candidates.append((f"{name}.{alt}", "same name, different ending", 0))

    print(f"Brand: {brand}  |  candidates: {len(candidates)}")
    print("DNS check first, then WHOIS for every ALIVE name.")
    print("WHOIS is slow by nature - expect a minute or two.\n")
    socket.setdefaulttimeout(3)

    rows = []
    for candidate, trick, dist in candidates:
        ip = check_dns(candidate)
        status = "ALIVE" if ip else "not resolving"
        info = {"created": None, "age_years": None, "registrar": None,
                "brand_owned": False}
        if ip:
            info = read_whois(candidate, name, brand)
            time.sleep(1)  # be polite to WHOIS servers; bursts get blocked
        risk = preliminary_risk(status, info)
        rows.append([candidate, trick, dist, status, ip or "", info["created"] or "",
                     info["age_years"] if info["age_years"] is not None else "",
                     info["registrar"] or "", "yes" if info["brand_owned"] else "no", risk])
        if ip:
            print(f"{candidate:26s} ALIVE -> {ip}")
            print(f"{'':26s} created {info['created']}  age {info['age_years']} yrs  "
                  f"registrar {info['registrar']}  brand-owned: "
                  f"{'yes' if info['brand_owned'] else 'no'}  => {risk}")
        else:
            print(f"{candidate:26s} not resolving  => {risk}")

    out_file = f"results_{name}.csv"
    with open(out_file, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["candidate_domain", "trick", "name_edit_distance", "dns_status",
                    "ip_address", "whois_created", "age_years", "registrar",
                    "brand_owned", "preliminary_risk"])
        w.writerows(rows)

    alive = sum(1 for r in rows if r[3] == "ALIVE")
    print(f"\nDone. {alive} of {len(rows)} candidates are ALIVE.")
    print(f"Full results saved to {out_file}")

if __name__ == "__main__":
    main()
