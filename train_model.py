# PhishTrace - Package 1: train the ML brain.
# Reads the PhishStorm file, trains two models on the URL-only features,
# prints each model's real accuracy on data it never saw, saves the better one.

import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score

# Features measured from the address text itself (length, dashes, digits,
# dots, lure words, and so on). The file also has page-content features
# (things you can only know after opening the website) - we leave those out,
# because our tool judges a domain by its name alone, before any visit.
FEATURES = [
    "NumDots", "SubdomainLevel", "PathLevel", "UrlLength", "NumDash",
    "NumDashInHostname", "AtSymbol", "TildeSymbol", "NumUnderscore",
    "NumPercent", "NumQueryComponents", "NumAmpersand", "NumHash",
    "NumNumericChars", "NoHttps", "RandomString", "IpAddress",
    "DomainInSubdomains", "DomainInPaths", "HttpsInHostname",
    "HostnameLength", "PathLength", "QueryLength", "DoubleSlashInPath",
    "NumSensitiveWords", "EmbeddedBrandName",
]

# 1. Load the data. CLASS_LABEL is the answer column: 0 = genuine, 1 = phishing.
#    The "id" column is only a row serial number, so it is never used.
df = pd.read_csv("Phishing_Legitimate_full.csv")
X = df[FEATURES]
y = df["CLASS_LABEL"]
print("Rows:", len(df), "| Features used:", len(FEATURES))

# 2. Hide 20% of the rows for testing. The models train on the other 80%.
#    stratify keeps the genuine/phishing balance equal in both parts.
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# 3. Model A: Logistic Regression - draws one straight dividing line
#    between genuine and phishing. StandardScaler first puts every
#    feature on the same scale so big numbers do not shout over small ones.
lr = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000))
lr.fit(X_train, y_train)
lr_acc = accuracy_score(y_test, lr.predict(X_test))
print("Logistic Regression accuracy:", round(lr_acc, 4))

# 4. Model B: Random Forest - 100 small decision trees, each votes,
#    majority wins. n_jobs=-1 uses every CPU core to finish faster.
rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
rf.fit(X_train, y_train)
rf_acc = accuracy_score(y_test, rf.predict(X_test))
print("Random Forest accuracy:", round(rf_acc, 4))

# 5. Save the better model together with its feature list, so Package 3
#    loads both and always feeds the model the same columns in the same order.
if rf_acc >= lr_acc:
    best, name = rf, "Random Forest"
else:
    best, name = lr, "Logistic Regression"
joblib.dump({"model": best, "features": FEATURES}, "phishtrace_model.pkl")
print("Saved phishtrace_model.pkl - winner:", name)
