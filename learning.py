"""Local, reviewer-supervised batch updates for the URL classifier."""
import json
from pathlib import Path
import secrets
import threading
import time

import phishtrace as pt

BATCH = 10
DATASET = "Phishing_Legitimate_full.csv"


def metrics(model, features, truth):
    from sklearn.metrics import confusion_matrix
    predictions = model.predict(features)
    tn, fp, fn, tp = map(int, confusion_matrix(truth, predictions, labels=[0, 1]).ravel())
    return dict(accuracy=(tp + tn) / len(truth), precision=tp / max(tp + fp, 1),
                recall=tp / (tp + fn), f1=2 * tp / (2 * tp + fp + fn),
                fpr=fp / (fp + tn))


def improves(before, after):
    return (after['f1'] > before['f1'] and after['fpr'] <= before['fpr']
            and all(after[k] >= before[k] for k in ('accuracy', 'precision', 'recall')))


def prepare(csv_path, columns, labels):
    """Reproduce train_model.py's split before adding local examples to training."""
    import pandas as pd
    from sklearn.model_selection import train_test_split

    if list(columns) != list(pt.extract_features("https://bank.test", "")):
        raise ValueError("The active model must use the original 26 URL features in order.")
    data = pd.read_csv(csv_path)
    if (not set(columns + ['CLASS_LABEL', 'id']).issubset(data)
            or data.id.tolist() != list(range(1, 10001))
            or data.CLASS_LABEL.value_counts().to_dict() != {0: 5000, 1: 5000}
            or data[columns].isna().any().any()):
        raise ValueError("Use the original 10,000-row training CSV in its original order.")
    train, valid, y, target = train_test_split(data[columns], data.CLASS_LABEL,
                                              test_size=0.2, random_state=42,
                                              stratify=data.CLASS_LABEL)
    new = pd.DataFrame([pt.extract_features("https://" + host, "") for host in labels],
                       columns=columns)
    train = pd.concat([train, new], ignore_index=True)
    y = pd.concat([y, pd.Series(list(labels.values()))], ignore_index=True)
    # Distinct rows can have identical URL feature vectors. Remove these overlaps
    # from both models' validation set, including matches to reviewed hosts.
    seen = set(train.itertuples(index=False, name=None))
    keep = [row not in seen for row in valid.itertuples(index=False, name=None)]
    valid, target = valid[keep], target[keep]
    if target.nunique() != 2 or len(valid) < 1000:
        raise ValueError("Insufficient separate validation data. Original model files retained.")
    return train, y, valid, target


def compare(csv_path, source, labels):
    from sklearn.ensemble import RandomForestClassifier

    current, columns = pt.load_model(source)
    columns = list(columns)
    train, y, valid, target = prepare(csv_path, columns, labels)
    before = metrics(current, valid, target)
    candidate = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=1)
    candidate.fit(train, y)
    after = metrics(candidate, valid, target)
    report = dict(before=before, after=after, accepted=improves(before, after),
                  verified=len(labels), validation=len(target), stamp=int(time.time()))
    return report, {'model': candidate, 'features': columns}


class Learning:
    def __init__(self, store, base=None):
        self.store = store
        self.base = Path(base or Path(__file__).resolve().parent)
        self.csv = self.base / DATASET
        self.lock = threading.Lock()
        self.worker = None
        self.error = ''

    def source(self):
        return pt.model_path(self.base, self.store.path.parent)

    @staticmethod
    def _labels(db):
        return dict(db.execute('SELECT host,label FROM ml_labels ORDER BY host'))

    def status(self):
        with self.store.db() as db:
            total, phish, pending = db.execute(
                "SELECT count(*),coalesce(sum(label),0),coalesce(sum(1-compared),0) FROM ml_labels"
            ).fetchone()
            version = self.store._value(db, 'ml_version')
            last = json.loads(self.store._value(db, 'ml_last'))
        missing = [p.name for p in (self.csv, self.base / 'phishtrace_model.pkl') if not p.is_file()]
        return dict(verified=total, phishing=phish, genuine=total-phish, pending=pending,
                    batch=BATCH, active=bool(version), last=last, missing=missing,
                    running=self.worker is not None and self.worker.is_alive(), error=self.error)

    def start(self, automatic=False):
        with self.lock:
            status = self.status()
            if status['running']:
                if automatic:
                    return
                raise ValueError("A model comparison is already running.")
            if automatic and (status['pending'] < BATCH or status['missing']):
                return
            if not status['pending']:
                raise ValueError("Verify a new case before comparing models.")
            if status['missing']:
                raise ValueError("Add the missing local files first.")
            self.error = ''
            self.worker = threading.Thread(target=self._run, name="ml-compare", daemon=True)
            self.worker.start()

    def restore(self):
        with self.lock, self.store.db(True) as db:
            if self.worker and self.worker.is_alive():
                raise ValueError("Wait for the comparison to finish.")
            if not (self.base / 'phishtrace_model.pkl').is_file():
                raise ValueError("The original model file is missing.")
            self.store.restore_model(db)

    def _run(self):
        try:
            self._compare_and_publish()
        except Exception as exc:
            self.error = "Comparison stopped. " + str(exc)[:200]

    def _compare_and_publish(self):
        with self.store.db() as db:
            snapshot = self._labels(db)
            version = self.store._value(db, 'ml_version')
        if not snapshot:
            return
        source = self.source()
        original_stat = source.stat()
        report, bundle = compare(self.csv, source, snapshot)
        new_version = secrets.token_hex(16)
        path = self.store.path.with_name("reviewed-" + new_version + ".pkl")
        # A file is selectable only once its version is committed. A failed
        # comparison, interrupted write or stale snapshot cannot switch models.
        try:
            if report['accepted']:
                import joblib
                joblib.dump(bundle, path, compress=3)
                pt.load_model(path)
            with self.store.db(True) as db:
                current_stat = source.stat()
                if (snapshot != self._labels(db) or version != self.store._value(db, 'ml_version')
                        or current_stat.st_ino != original_stat.st_ino
                        or current_stat.st_mtime_ns != original_stat.st_mtime_ns):
                    raise ValueError("The model or verified cases changed. Compare again.")
                if report['accepted']:
                    db.execute("UPDATE meta SET v=? WHERE k='ml_version'", (new_version,))
                    db.execute("UPDATE ml_labels SET applied=1")
                db.execute("UPDATE ml_labels SET compared=1")
                db.execute("UPDATE meta SET v=? WHERE k='ml_last'", (json.dumps(report),))
                self.store._log(db, 'local', 'Model updated' if report['accepted'] else 'Model retained',
                                f"Compared on {report['validation']} validation rows after {len(snapshot)} labels.")
        except Exception:
            path.unlink(missing_ok=True)
            raise
        if report['accepted'] and version and source.name == 'reviewed-' + version + '.pkl':
            # The original model is never overwritten or removed.
            try:
                source.unlink(missing_ok=True)
            except OSError:
                pass  # An inactive model file cannot change the selected version.
