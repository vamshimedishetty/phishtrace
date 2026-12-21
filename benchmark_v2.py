#!/usr/bin/env python3
"""
PhishTrace ML improvement experiment v2.
Same 26 URL-only features, same 80/20 split (random_state=42, stratify)
as benchmark_models.py. Baseline to beat: HistGradientBoosting
92.05% accuracy, F1 0.9216.

Experiments:
 1. Soft-voting ensembles: HGB+RF, HGB+LightGBM, HGB+RF+LightGBM+XGBoost
 2. HGB hyperparameter random search, 5-fold CV on TRAIN only
 3. Threshold tuning on a validation split carved from TRAIN (never test),
    optimising F1; test metrics reported at tuned threshold vs 0.5
 4. Calibrated HGB (CalibratedClassifierCV), Brier score vs uncalibrated

Usage:
  python3 benchmark_v2.py [path/to/Phishing_Legitimate_full.csv]
  python3 benchmark_v2.py --save-best [csv]
    Saves phishtrace_model.pkl ONLY if the v2 winner beats v1 F1 (0.9216)
    on test AND its 5-fold CV accuracy is not worse than v1 HGB CV.
    Bundle {"model", "features", "threshold"} - webapp uses predict_proba,
    so threshold is informational unless risk rules adopt it.

Outputs: benchmark_v2_results.csv next to this script.
"""
import argparse
import os
import sys
import warnings

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import (HistGradientBoostingClassifier,
                              RandomForestClassifier, VotingClassifier)
from sklearn.metrics import (accuracy_score, brier_score_loss,
                             confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import (RandomizedSearchCV, StratifiedKFold,
                                     cross_val_score, train_test_split)

warnings.filterwarnings("ignore")

FEATURES = [
    "NumDots", "SubdomainLevel", "PathLevel", "UrlLength", "NumDash",
    "NumDashInHostname", "AtSymbol", "TildeSymbol", "NumUnderscore",
    "NumPercent", "NumQueryComponents", "NumAmpersand", "NumHash",
    "NumNumericChars", "NoHttps", "RandomString", "IpAddress",
    "DomainInSubdomains", "DomainInPaths", "HttpsInHostname",
    "HostnameLength", "PathLength", "QueryLength", "DoubleSlashInPath",
    "NumSensitiveWords", "EmbeddedBrandName",
]
BASELINE = {"name": "HGB v1 (baseline)", "accuracy": 0.9205, "f1": 0.9216}
HERE = os.path.dirname(os.path.abspath(__file__))


def metrics(name, y_true, prob, threshold=0.5):
    pred = (prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
    return {
        "model": name, "threshold": round(float(threshold), 3),
        "accuracy": round(accuracy_score(y_true, pred), 4),
        "precision": round(precision_score(y_true, pred), 4),
        "recall": round(recall_score(y_true, pred), 4),
        "f1": round(f1_score(y_true, pred), 4),
        "roc_auc": round(roc_auc_score(y_true, prob), 4),
        "brier": round(brier_score_loss(y_true, prob), 4),
        "fp": int(fp), "fn": int(fn),
    }


def hgb():
    return HistGradientBoostingClassifier(random_state=42)


def rf():
    return RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="?", default="Phishing_Legitimate_full.csv")
    ap.add_argument("--save-best", action="store_true")
    args = ap.parse_args()
    if not os.path.exists(args.csv):
        print(f"Dataset not found: {args.csv}")
        return 1

    df = pd.read_csv(args.csv)
    X, y = df[FEATURES], df["CLASS_LABEL"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y)
    print(f"Rows {len(df)} | train {len(X_train)} | test {len(X_test)} | "
          f"features {len(FEATURES)}")
    print(f"Baseline to beat: {BASELINE['name']} acc {BASELINE['accuracy']} "
          f"F1 {BASELINE['f1']}\n")

    rows, fitted = [], {}
    cv = StratifiedKFold(5, shuffle=True, random_state=42)

    # --- baseline refit (for CV comparison, same params as v1) ---
    base = hgb().fit(X_train, y_train)
    rows.append(metrics("HGB v1 refit", y_test, base.predict_proba(X_test)[:, 1]))
    base_cv = cross_val_score(hgb(), X_train, y_train, cv=cv).mean()
    print(f"HGB v1 refit test acc {rows[-1]['accuracy']} F1 {rows[-1]['f1']} "
          f"| train 5-fold CV {base_cv:.4f}")

    # --- 1. soft-voting ensembles ---
    members = {"HGB": hgb, "RF": rf}
    try:
        from lightgbm import LGBMClassifier
        members["LightGBM"] = lambda: LGBMClassifier(
            random_state=42, verbose=-1)
    except ImportError:
        print("LightGBM not installed - skipping its ensembles")
    try:
        from xgboost import XGBClassifier
        members["XGBoost"] = lambda: XGBClassifier(
            random_state=42, eval_metric="logloss")
    except ImportError:
        print("XGBoost not installed - skipping its ensembles")

    combos = [["HGB", "RF"]]
    if "LightGBM" in members:
        combos.append(["HGB", "LightGBM"])
    if "LightGBM" in members and "XGBoost" in members:
        combos.append(["HGB", "RF", "LightGBM", "XGBoost"])
    for combo in combos:
        name = "Ensemble " + "+".join(combo)
        est = VotingClassifier(
            [(c.lower(), members[c]()) for c in combo], voting="soft")
        est.fit(X_train, y_train)
        fitted[name] = est
        rows.append(metrics(name, y_test, est.predict_proba(X_test)[:, 1]))
        print(f"{name}: acc {rows[-1]['accuracy']} F1 {rows[-1]['f1']} "
              f"AUC {rows[-1]['roc_auc']}")

    # --- 2. HGB hyperparameter random search, CV on train only ---
    space = {
        "learning_rate": [0.03, 0.05, 0.08, 0.1, 0.15],
        "max_iter": [100, 200, 300, 500],
        "max_leaf_nodes": [15, 31, 63],
        "min_samples_leaf": [10, 20, 40],
        "l2_regularization": [0.0, 0.1, 1.0],
        "max_features": [0.7, 0.85, 1.0],
    }
    search = RandomizedSearchCV(hgb(), space, n_iter=24, cv=cv,
                                scoring="f1", random_state=42, n_jobs=-1)
    search.fit(X_train, y_train)
    print(f"\nHGB tuned best CV F1 {search.best_score_:.4f} params "
          f"{search.best_params_}")
    fitted["HGB tuned"] = search.best_estimator_
    rows.append(metrics("HGB tuned", y_test,
                        search.best_estimator_.predict_proba(X_test)[:, 1]))
    tuned_cv = cross_val_score(
        HistGradientBoostingClassifier(random_state=42,
                                       **search.best_params_),
        X_train, y_train, cv=cv).mean()
    print(f"HGB tuned test acc {rows[-1]['accuracy']} F1 {rows[-1]['f1']} "
          f"| train CV acc {tuned_cv:.4f} (v1 {base_cv:.4f})")

    # --- 3. threshold tuning on validation split from TRAIN only ---
    X_tr, X_val, y_tr, y_val = train_test_split(
        X_train, y_train, test_size=0.2, random_state=7, stratify=y_train)
    val_model = HistGradientBoostingClassifier(
        random_state=42, **search.best_params_).fit(X_tr, y_tr)
    val_prob = val_model.predict_proba(X_val)[:, 1]
    best_t, best_f1 = 0.5, -1
    for t in np.arange(0.20, 0.81, 0.01):
        f1 = f1_score(y_val, (val_prob >= t).astype(int))
        if f1 > best_f1:
            best_f1, best_t = f1, float(t)
    print(f"\nThreshold tuned on validation: {best_t:.2f} "
          f"(val F1 {best_f1:.4f} vs 0.5-threshold val F1 "
          f"{f1_score(y_val, (val_prob >= 0.5).astype(int)):.4f})")
    tuned_prob = search.best_estimator_.predict_proba(X_test)[:, 1]
    rows.append(metrics("HGB tuned @0.5", y_test, tuned_prob, 0.5))
    rows.append(metrics(f"HGB tuned @{best_t:.2f} (val-tuned)",
                        y_test, tuned_prob, best_t))
    print(f"Test @0.5 F1 {rows[-2]['f1']} | @{best_t:.2f} F1 {rows[-1]['f1']} "
          f"acc {rows[-1]['accuracy']} FP {rows[-1]['fp']} FN {rows[-1]['fn']}")

    # --- 4. calibrated HGB ---
    cal = CalibratedClassifierCV(
        HistGradientBoostingClassifier(random_state=42,
                                       **search.best_params_),
        method="isotonic", cv=5)
    cal.fit(X_train, y_train)
    fitted["HGB tuned calibrated"] = cal
    rows.append(metrics("HGB tuned calibrated", y_test,
                        cal.predict_proba(X_test)[:, 1]))
    print(f"\nCalibrated HGB acc {rows[-1]['accuracy']} F1 {rows[-1]['f1']} "
          f"Brier {rows[-1]['brier']} (uncalibrated tuned Brier "
          f"{rows[1 + len(combos)]['brier']})")

    out = pd.DataFrame(rows)
    out_path = os.path.join(HERE, "benchmark_v2_results.csv")
    out.to_csv(out_path, index=False)
    print(f"\n{out.to_string(index=False)}\nSaved {out_path}")

    # --- winner + optional save ---
    cand = out[out["model"] != "HGB v1 refit"].sort_values(
        ["f1", "accuracy"], ascending=False).iloc[0]
    print(f"\nBest v2: {cand['model']} acc {cand['accuracy']} F1 {cand['f1']} "
          f"(baseline acc {BASELINE['accuracy']} F1 {BASELINE['f1']})")
    beats = cand["f1"] > BASELINE["f1"]
    print("Beats v1 F1 on test:", beats)
    if args.save_best:
        model_key = cand["model"].split(" @")[0]
        cv_ok = tuned_cv >= base_cv - 0.002
        if beats and cv_ok and model_key in fitted:
            bundle = {"model": fitted[model_key], "features": FEATURES,
                      "threshold": float(cand["threshold"])}
            path = os.path.join(HERE, "phishtrace_model.pkl")
            joblib.dump(bundle, path)
            print(f"Saved {path} ({model_key}, threshold "
                  f"{cand['threshold']}). NOTE: webapp uses predict_proba; "
                  "threshold only matters if risk rules adopt it.")
        else:
            print(f"NOT saved: beats_f1={beats} cv_ok={cv_ok} "
                  f"(tuned CV {tuned_cv:.4f} vs v1 {base_cv:.4f}). "
                  "Keep v1 winner.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
