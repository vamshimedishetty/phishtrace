# PhishTrace — improvement brief

For anyone improving this project: please read the guardrails first, then pick
from the priority list. Small, tested changes beat big rewrites.

## Guardrails (do not break these)

- **Passive only.** Public DNS/WHOIS lookups and URL-text analysis only.
  Never visit, fetch, screenshot, or scan a suspect site, and never deploy
  credential-harvesting kits (zphisher/lphisher etc.) for testing. Test with
  recorded/synthetic URL strings and sample messages instead.
- **ML output is a probability, not proof.** Wording everywhere must stay
  "suspicious pattern / risk", never "confirmed phishing". A human reviews
  before any takedown complaint is filed.
- **Accuracy honesty.** Current benchmark (same 26 URL-only features, same
  split): HGB+LightGBM ensemble 92.20%, HistGradientBoosting 92.05%,
  LightGBM 92.00%, XGBoost 91.55%, Random Forest 91.05%,
  Logistic Regression 84.85%; 5-fold CV ~91%. Random Forest stays the
  deployed model for now (owner's decision); the benchmark winners are a
  documented upgrade path, not a silent swap.
  Do not chase 99% with page-content or leaked features — those are not
  available before visiting a site, which this tool deliberately never does.
- **No secrets, no personal data** in the repo: no keys, tokens, passwords,
  phone numbers, model `.pkl`, dataset, or real scan reports/results.
- **Keep it runnable with stdlib + requirements.txt** (pandas, scikit-learn,
  joblib). New heavy dependencies need a clear payoff.

## Known gaps, in priority order

1. **CLI ML scoring gap** — `phishtrace.py` scores ML only for ALIVE
   candidates (inside `if ip:`), so non-resolving rows have blank `ml_prob`.
   The web app already scores every candidate; bring the CLI in line.
2. **Dataset onboarding** — the repo has no dataset (by design). The README
   names the PhishStorm dataset and says to place
   `Phishing_Legitimate_full.csv` in the folder, but not where to get it or
   its expected columns, so a fresh clone still cannot train. Document the
   source, licence, and the 26 feature columns + `CLASS_LABEL`.
3. **Tests** — there are none. Highest-value first tests: feature extractor
   on known URLs, `final_risk` rule table, brand-owned WHOIS parsing
   (including the old whole-WHOIS substring false positive), Email/SMS
   verdict on the built-in phishing vs genuine samples, PDF generation.
4. **WHOIS "unknown" handling** — many rows show registrar/age unknown when
   registries hide data or throttle. Make the UI/report say *why* (hidden vs
   throttled vs not registered) instead of a bare blank, and consider
   caching WHOIS results between rescans.
5. **Homograph / punycode detection** — flag `xn--` domains and look-alike
   Unicode letters in candidate generation and Check-a-link.
6. **QR-code (quishing) check** — decode a QR image to its URL, then reuse
   the existing Check-a-link scoring. Decode locally; never open the link.
7. **Watchlist scheduling** — the watchlist page exists; add an optional
   scheduled rescan with a NEW-domain alert instead of manual rescans only.

## How to propose a change

- Fork the repo, work on a branch, and open a pull request — `main` stays
  as the owner left it until a PR is reviewed and merged.
- One improvement per pull request, with before/after evidence (test output
  or screenshot) and any number you claim reproduced from a real run.
- If a change alters risk categories or counts, say so explicitly — report
  and presentation numbers must stay in sync with the code.
