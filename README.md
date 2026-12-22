# PhishTrace

Automated Footprinting & ML-Based Detection of Look-Alike Phishing Domains.

PhishTrace watches the names *around* a brand's real domain and works through five stages.

1. **Find** — generate one-letter look-alike variants (missing/doubled/swapped letters, look-alike swaps, alternate TLDs)
2. **Verify** — passive DNS + WHOIS checks, brand-ownership rule, ML pattern score for every candidate
3. **Report** — final risk per candidate (HIGH / MEDIUM / LOW / SAFE-brand-owned / WATCH), presentable PDF report, CSV export
4. **Act** — registrar takedown evidence pack + abuse draft, blocklist export (hosts/Pi-hole format)
5. **Watch** — saved scans, NEW-domain badges on rescan, watchlist page

Use **Check a link** to see a URL or domain's ML score and local block status. **Email & SMS** accepts individual links too, and gives a verdict with reasons for full messages. The JSON API is available at `GET /api/check?domain=...`.

The scanner checks DNS, WHOIS and URL patterns without visiting candidate sites. ML scores indicate which cases deserve attention. A reviewer confirms an exact hostname before distribution.

## Protection

Open [Protection](http://127.0.0.1:8090/protection) for incident review, possible campaigns, paired browser rules and the lab DNS filter. Read the [quick demo and pairing guide](PROTECTION.md). Press **Load demo** to try it without a live scan. The dashboard and client feed listen on loopback only. Your system DNS settings stay unchanged.

HIGH and MEDIUM findings open review cases unless marked as brand-owned. [Filter the incident queue](PROTECTION.md#review-high-and-medium-findings) by risk and status. Only reviewer confirmation publishes a block.

### Continuous ML

In **Protection**, verify genuine or phishing labels after reviewing real cases. After 10 new verified hosts, PhishTrace trains a candidate Random Forest locally. **Compare now** runs a smaller batch. The app switches only when F1 improves without a regression in accuracy, precision, recall or false positive rate. The [learning guide](PROTECTION.md#continuous-ml) explains how to review a label, read the comparison and restore the original model.

### Existing Kali checkout

Stop the old process with Ctrl+C. After pulling the update, run the usual commands.

```bash
cd ~/phishtrace
source venv/bin/activate
python3 webapp.py
```

Keep your existing locally trained model and saved scans in the project directory. Only load model files you trained or trust.

If you keep the Git checkout in `~/phishtrace/repo-v71` and run a separate copy in `~/phishtrace`, stop the running app and use the following commands to update the application files. They leave the model, dataset, virtual environment and saved cases in place.

```bash
cd ~/phishtrace &&
git -C repo-v71 pull --ff-only origin main &&
cp -a --backup=numbered repo-v71/{webapp.py,phishtrace.py,protection.py,gateway.py,resolver.py,learning.py,console.html,extension,start.sh,PROTECTION.md} . &&
source venv/bin/activate &&
python3 webapp.py --open
```

## ML model

26 URL-text features, trained on the PhishStorm dataset (10,000 rows). Benchmark of 12 models on the same split (`benchmark_models.py`): HistGradientBoosting 92.05% accuracy / F1 0.9216, LightGBM 92.00%, XGBoost 91.55%, Random Forest 91.05%, Logistic Regression 84.85%. See `benchmark_results.csv`.

## Run in a fresh checkout

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
# place Phishing_Legitimate_full.csv in this folder, then train:
python3 train_model.py            # or: python3 benchmark_models.py --save-best
python3 webapp.py                 # open http://localhost:8090
```

CLI scan: `python3 phishtrace.py icicibank.com`

## Files

- `protection.py` — incident review, campaign matching (infrastructure + privacy-safe message lure fingerprints) and versioned blocklist
- `learning.py` — local retraining, validation and model selection
- `gateway.py` and `resolver.py` — paired-client API and DNS proxy
- `extension/` — Firefox and Chromium extensions

- `webapp.py` — local web app (Python stdlib server, port 8090)
- `phishtrace.py` — scan engine (variants, DNS/WHOIS, ML scoring, risk rules, report)
- `footprint.py` — footprinting stage
- `train_model.py` — original model training (LR vs Random Forest)
- `benchmark_models.py` — 12-model benchmark with cross-validation
- `benchmark_results.csv` — benchmark numbers

Model file (`phishtrace_model.pkl`), dataset, and scan outputs are not in this repo — train locally to generate the model.
