"""Feedback and model comparisons run locally with isolated state."""
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from gateway import Hub
from learning import BATCH, DATASET, Learning, compare, improves, prepare
from protection import DEMO, Store
import phishtrace as pt

ROOT = Path(__file__).resolve().parents[1]
SCORES = dict(accuracy=.9, precision=.9, recall=.9, f1=.9, fpr=.1)


class Feedback(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.store = Store(self.base / 'state')
        self.hub = Hub(self.store)
        self.ml = self.hub.learning = Learning(self.store, self.base)
        self.original = self.base / 'phishtrace_model.pkl'
        self.original.write_bytes(b'original')
        self.ml.csv.touch()

    def verify(self, index, phishing=True):
        host = f"fixture-{index}.offline"
        number = self.store.report(host)
        self.store.decide(host, 'confirm' if phishing else 'dismiss', number)
        self.hub.action(dict(task='label', host=host, id=number,
                             label='phishing' if phishing else 'genuine'))
        return host, number

    def wait(self):
        self.ml.worker.join(timeout=12)
        self.assertFalse(self.ml.worker.is_alive())
        return self.ml.status()

    def test_label_requires_independent_verification(self):
        self.store.demo()
        for host in (DEMO, 'other.test', 'demo.example.org'):
            n = self.store.report(host)
            self.store.decide(host, 'confirm', n)
            with self.assertRaises(ValueError):
                self.store.label(host, n, 'phishing')
        host = "one.offline"
        n = self.store.report(host)
        with self.assertRaises(ValueError):
            self.store.label(host, n, 'phishing')
        self.store.decide(host, 'dismiss', n)
        self.assertEqual(self.ml.status()['verified'], 0)
        with self.assertRaises(ValueError):
            self.store.label(host, n, 'phishing')
        with self.assertRaises(ValueError):
            self.store.label(host, n+1, 'genuine')
        for _ in range(2):
            self.store.label(host, n, 'genuine')
        self.assertEqual(self.ml.status()['genuine'], 1)
        self.store.decide(host, 'reopen', n)
        self.assertEqual(self.ml.status()['verified'], 0)

    def test_gate(self):
        better = dict(SCORES, f1=.91)
        self.assertTrue(improves(SCORES, better))
        self.assertFalse(improves(SCORES, SCORES))
        for key in SCORES:
            self.assertFalse(improves(SCORES, {**better, key: .11 if key == 'fpr' else .89}))

    def test_retention_and_batch(self):
        for i in range(BATCH-1):
            self.verify(i, i % 2 == 0)
        self.assertIsNone(self.ml.worker)
        report = dict(accepted=False, validation=1300)
        with patch('learning.compare', return_value=(report, {})) as run:
            self.verify(BATCH)
            status = self.wait()
            self.assertEqual(len(run.call_args.args[2]), BATCH)
        self.assertEqual(status['error'], '')
        self.assertEqual(status['pending'], 0)
        self.assertFalse(status['active'])
        self.assertEqual(self.ml.source(), self.original)
        self.assertEqual(Learning(Store(self.base / 'state'), self.base).status()['last'], report)
        with self.assertRaises(ValueError):
            self.ml.start()

    @unittest.skipUnless(find_spec('joblib'), 'Needs joblib')
    def test_promotion_restore_and_label_correction(self):
        host, n = self.verify(1)
        def promote():
            with patch('learning.compare', return_value=(
                    dict(accepted=True, validation=1200), dict(model='candidate', features=['NumDots']))):
                self.hub.action({'task':'compare'})
                self.assertEqual(self.wait()['error'], '')
            self.assertTrue(self.ml.status()['active'])
            path = pt.model_path(self.base, self.base / 'state')
            self.assertEqual(pt.load_model(path)[0], 'candidate')
            self.assertEqual(self.original.read_bytes(), b'original')
        promote()
        self.hub.action({'task':'restore'})
        self.assertEqual(self.ml.source(), self.original)
        self.verify(2, False)
        promote()
        self.store.decide(host, 'revoke', n)
        self.assertEqual(self.ml.source(), self.original)
        self.assertFalse(self.ml.status()['active'])
        self.assertEqual(self.ml.status()['pending'], 1)
        self.assertEqual(self.original.read_bytes(), b'original')

    def test_stale_comparison_and_missing_data(self):
        host, n = self.verify(1)
        entered, resume = threading.Event(), threading.Event()
        def slow_run(*args):
            entered.set()
            resume.wait(5)
            return dict(accepted=False, validation=1300), {}
        with patch('learning.compare', side_effect=slow_run):
            self.ml.start()
            self.assertTrue(entered.wait(5))
            self.store.label(host, n, 'remove')
            resume.set()
            self.assertIn('changed', self.wait()['error'])
        self.assertEqual(self.ml.status()['last'], {})
        self.ml.csv.unlink()
        self.verify(2)
        self.assertIn(DATASET, self.ml.status()['missing'])
        with self.assertRaises(ValueError):
            self.ml.start()
        self.assertEqual(self.ml.source(), self.original)

    @unittest.skipUnless((ROOT / DATASET).is_file() and (ROOT / 'phishtrace_model.pkl').is_file(),
                         'Needs trusted local model and training CSV')
    def test_real_forest_and_separate_validation(self):
        labels = {f'fixture-{i}.offline':i % 2 for i in range(BATCH)}
        report, bundle = compare(ROOT / DATASET, ROOT / 'phishtrace_model.pkl', labels)
        self.assertEqual(bundle['model'].n_estimators, 100)
        train, y, valid, truth = prepare(ROOT / DATASET, bundle['features'], labels)
        self.assertEqual(len(train), 8000+BATCH)
        self.assertEqual(y.tail(BATCH).tolist(), list(labels.values()))
        self.assertFalse(set(map(tuple, train.values)) & set(map(tuple, valid.values)))
        self.assertEqual(report['validation'], len(truth))
        self.assertEqual(set(report['after']), set(SCORES))
        self.assertEqual(report['accepted'], improves(report['before'], report['after']))
