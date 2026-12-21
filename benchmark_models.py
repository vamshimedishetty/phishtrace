#!/usr/bin/env python3
"""
PhishTrace ML benchmark - same 26 URL-only features, same 80/20 split
(random_state=42, stratify) as the original trian_model.py, so every
number here is directly comparable with the current model
(Random Forest 91.05%, Logistic Regression 84.85%).

Why only 26 features: the CSV also carries page-content features
(measured AFTER opening a website). PhishTrace judges a domain by its
name alone and never visits suspect sites, so page-content features
are not available at prediction time. Training on them inflates
accuracy on paper (this is where many "99%" claims come from) and
produces a model that cannot run in the real tool.

Usage:
  python3 benchmark_models.py [path/to/Phishing_Legitimate_full.csv]
  python3 benchmark_models.py --save-best [csv]

Outputs (next to this script):
  benchmark_results.csv   - one row per model, all metrics
  benchmark_summary.md    - markdown table + winner + feature importances
  phishtrace_model.pkl    - only with --save-best: winner retrained on the
                            train split, bundle {"model", "features"},
                            compatible with phishtrace.load_model()

Optional models: XGBoost / LightGBM run only if importable.
  pip install xgboost lightgbm
"""
import argparse
import os
import sys
import warnings

import joblib
import pandas as pd
from sklearn.ensemble import (ExtraTreesClassifier,
                              HistGradientBoostingClassifier,
                              RandomForestClassifier)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC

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

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CSV_CANDIDATES = [
    os.path.join(HERE, "Phishing_Legitimate_full.csv"),
    os.path.expanduser(
        "~/phishtrace/Phishing_Legitimate_full.csv"),
    os.path.expanduser(
        "~/workspace/goals/hackers-techniques-and-tools-subject-project"
        "/files/phishtrace/data/Phishing_Legitimate_full.csv"),
]


def build_models():
    """name -> (estimator, is_tree_for_importance)"""
    models = {
        "Logistic Regression": (
            make_pipeline(StandardScaler(),
                          LogisticRegression(max_iter=1000)), False),
        "Random Forest (100) [current]": (
            RandomForestClassifier(n_estimators=100, random_state=42,
                                   n_jobs=-1), True),
        "Random Forest (300)": (
            RandomForestClassifier(n_estimators=300, random_state=42,
                                   n_jobs=-1), True),
        "Random Forest (300, depth=12)": (
            RandomForestClassifier(n_estimators=300, max_depth=12,
                                   random_state=42, n_jobs=-1), True),
        "Random Forest (300, min_leaf=2)": (
            RandomForestClassifier(n_estimators=300, min_samples_leaf=2,
                                   random_state=42, n_jobs=-1), True),
        "ExtraTrees (300)": (
            ExtraTreesClassifier(n_estimators=300, random_state=42,
                                 n_jobs=-1), True),
        "HistGradientBoosting": (
            HistGradientBoostingClassifier(random_state=42), False),
        "HistGradientBoosting (tuned)": (
            HistGradientBoostingClassifier(
                learning_rate=0.06, max_iter=400, max_depth=None,
                min_samples_leaf=10, random_state=42), False),
        "SVM RBF (scaled)": (
            make_pipeline(StandardScaler(),
                          SVC(C=10, gamma="scale", probability=True,
                              random_state=42)), False),
        "MLP (128,64) scaled": (
            make_pipeline(StandardScaler(),
                          MLPClassifier(hidden_layer_sizes=(128, 64),
                                        max_iter=500, random_state=42)),
            False),
    }
    try:
        from xgboost import XGBClassifier
        models["XGBoost"] = (
            XGBClassifier(n_estimators=400, learning_rate=0.06,
                          max_depth=6, subsample=0.9, colsample_bytree=0.9,
                          eval_metric="logloss", random_state=42,
                          n_jobs=-1), True)
    except ImportError:
        print("[skip] XGBoost not installed  ->  pip install xgboost")
    try:
        from lightgbm import LGBMClassifier
        models["LightGBM"] = (
            LGBMClassifier(n_estimators=400, learning_rate=0.06,
                           random_state=42, n_jobs=-1, verbose=-1), True)
    except ImportError:
        print("[skip] LightGBM not installed ->  pip install lightgbm")
    return models


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="?", default=None)
    ap.add_argument("--save-best", action="store_true",
                    help="retrain winner on train split, dump pkl bundle")
    args = ap.parse_args()

    csv_path = args.csv
    if csv_path is None:
        for cand in DEFAULT_CSV_CANDIDATES:
            if os.path.exists(cand):
                csv_path = cand
                break
    if not csv_path or not os.path.exists(csv_path):
        sys.exit("Dataset CSV not found. Pass its path as an argument.")

    df = pd.read_csv(csv_path)
    missing = [c for c in FEATURES + ["CLASS_LABEL"] if c not in df.columns]
    if missing:
        sys.exit(f"CSV missing columns: {missing}")
    X, y = df[FEATURES], df["CLASS_LABEL"]
    print(f"Dataset: {csv_path}")
    print(f"Rows: {len(df)} | Features: {len(FEATURES)} | "
          f"phishing={int((y == 1).sum())} genuine={int((y == 0).sum())}")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y)
    print(f"Train: {len(X_train)} | Test: {len(X_test)} "
          f"(same split as original script)\n")

    models = build_models()
    rows, fitted = [], {}
    for name, (est, is_tree) in models.items():
        est.fit(X_train, y_train)
        pred = est.predict(X_test)
        proba = est.predict_proba(X_test)[:, 1]
        tn, fp, fn, tp = confusion_matrix(y_test, pred).ravel()
        row = {
            "model": name,
            "accuracy": round(accuracy_score(y_test, pred), 4),
            "precision": round(precision_score(y_test, pred), 4),
            "recall": round(recall_score(y_test, pred), 4),
            "f1": round(f1_score(y_test, pred), 4),
            "roc_auc": round(roc_auc_score(y_test, proba), 4),
            "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        }
        rows.append(row)
        fitted[name] = (est, is_tree)
        print(f"{name:38s} acc={row['accuracy']:.4f} "
              f"P={row['precision']:.4f} R={row['recall']:.4f} "
              f"F1={row['f1']:.4f} AUC={row['roc_auc']:.4f} "
              f"FP={fp} FN={fn}")

    # Winner: F1 first (balance of false alarms vs missed phish), then acc.
    ranked = sorted(rows, key=lambda r: (r["f1"], r["accuracy"]),
                    reverse=True)
    winner = ranked[0]["model"]
    print(f"\nWinner by F1 then accuracy: {winner}")

    # 5-fold CV on the top 4 (fresh clones via sklearn clone) - checks the
    # single split was not a lucky/unlucky draw.
    from sklearn.base import clone
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_rows = []
    print("\n5-fold CV (train split) for top 4:")
    for r in ranked[:4]:
        est = clone(fitted[r["model"]][0])
        scores = cross_val_score(est, X_train, y_train, cv=cv,
                                 scoring="accuracy", n_jobs=1)
        cv_rows.append((r["model"], scores.mean(), scores.std()))
        print(f"  {r['model']:38s} {scores.mean():.4f} +/- {scores.std():.4f}")

    # Feature importances for tree models.
    imp_lines = []
    for name, (est, is_tree) in fitted.items():
        if is_tree and hasattr(est, "feature_importances_"):
            pairs = sorted(zip(FEATURES, est.feature_importances_),
                           key=lambda p: p[1], reverse=True)
            imp_lines.append(f"\n### {name}\n")
            for feat, val in pairs[:10]:
                imp_lines.append(f"- {feat}: {val:.4f}")
            print(f"\nTop features [{name}]: " +
                  ", ".join(f"{f}={v:.3f}" for f, v in pairs[:5]))

    out_csv = os.path.join(HERE, "benchmark_results.csv")
    pd.DataFrame(rows).to_csv(out_csv, index=False)

    md = ["# PhishTrace ML benchmark results", "",
          f"Dataset rows: {len(df)} | 26 URL-only features | "
          f"80/20 split random_state=42 (same as original) | "
          f"test rows: {len(X_test)}", "",
          "| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FP | FN |",
          "|---|---|---|---|---|---|---|---|"]
    for r in ranked:
        md.append(f"| {r['model']} | {r['accuracy']:.4f} | "
                  f"{r['precision']:.4f} | {r['recall']:.4f} | {r['f1']:.4f} "
                  f"| {r['roc_auc']:.4f} | {r['fp']} | {r['fn']} |")
    md += ["", f"**Winner (F1, then accuracy): {winner}**", "",
           "## 5-fold CV accuracy (train split, top 4)", ""]
    for name, mean, std in cv_rows:
        md.append(f"- {name}: {mean:.4f} +/- {std:.4f}")
    md += ["", "## Feature importances (tree models, top 10)"] + imp_lines
    out_md = os.path.join(HERE, "benchmark_summary.md")
    with open(out_md, "w") as f:
        f.write("\n".join(md) + "\n")
    print(f"\nWrote {out_csv}\nWrote {out_md}")

    if args.save_best:
        est, _ = fitted[winner]
        # Already fitted on the train split above; dump compatible bundle.
        out_pkl = os.path.join(HERE, "phishtrace_model.pkl")
        joblib.dump({"model": est, "features": FEATURES}, out_pkl)
        print(f"Saved winner bundle -> {out_pkl} ({winner})")
        print("Copy it into ~/phishtrace/ after backing up the old pkl.")


if __name__ == "__main__":
    main()
